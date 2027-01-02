#!/usr/bin/env python3
"""Full-page Skyroom recorder: CDP screencast (whole page incl. board)
+ audio tracks from media elements, muxed with ffmpeg.
Usage: ICE_SERVERS_JSON='[...]' record_full.py <url> <seconds> <outdir>
"""
import asyncio, base64, hashlib, hmac, json, os, subprocess, sys, time, urllib.request
from playwright.async_api import async_playwright

CHROME = os.environ.get("CHROME_BIN", "/home/hatch/workspace/skyroom-record/browsers/chrome-headless-shell/linux-159.0.8154.112/chrome-headless-shell-linux64/chrome-headless-shell")


CONTROL_WINDOW = 120  # seconds

def verify_control(raw, key, now, seen):
    """Return the command if raw is a fresh, correctly signed, non-replayed
    control message, else None. Format: cmd|unix_ts|nonce|sig16 where sig16
    is HMAC-SHA256(key, "cmd|unix_ts|nonce") truncated to 16 hex chars.
    Never raises on malformed input: a bad message on the public topic must
    be rejected, not crash the recording."""
    if not key or not isinstance(raw, str):
        return None
    parts = raw.rsplit("|", 3)
    if len(parts) != 4:
        return None
    cmd, ts_s, nonce, sig = parts
    if not cmd or not nonce or len(nonce) > 64:
        return None
    try:
        ts = int(ts_s)
    except (TypeError, ValueError):
        return None
    if abs(now - ts) >= CONTROL_WINDOW:
        return None
    expected = hmac.new(key.encode(), (cmd + "|" + ts_s + "|" + nonce).encode(),
                        hashlib.sha256).hexdigest()[:16]
    if not hmac.compare_digest(sig, expected):
        return None
    for n, t in list(seen.items()):
        if abs(now - t) >= CONTROL_WINDOW:
            del seen[n]
    if nonce in seen:
        return None
    seen[nonce] = ts
    return cmd

def init_script(ice):
    return """
const ICESETS = %s; let __iceIdx = 0;
const OrigPC = window.RTCPeerConnection;
window.__pcs = [];
window.RTCPeerConnection = function(config, ...rest) {
  config = config || {};
  config.iceServers = ICESETS[__iceIdx++ %% ICESETS.length]; console.log('PC ice set', __iceIdx);
  config.iceTransportPolicy = '%s';
  const pc = new OrigPC(config, ...rest);
  window.__pcs.push(pc);
  pc.addEventListener('iceconnectionstatechange', () => console.log('ICE', pc.iceConnectionState));
  const VBW = %d;
  if (VBW !== 0) {
    const munge = d => { if (!d || !d.sdp) return d;
      const lines = d.sdp.split(String.fromCharCode(10)); const out = []; let inVideo = false;
      for (const l of lines) { if (l.startsWith('m=')) inVideo = l.startsWith('m=video');
        if (inVideo && (l.startsWith('b=AS:') || l.startsWith('b=TIAS:'))) continue;
        out.push(l); if (inVideo && l.startsWith('c=')) out.push('b=AS:' + VBW); if (VBW < 0 && l.startsWith('m=video')) { out[out.length-1] = l.replace(/m=video \d+/, 'm=video 0'); } }
      return {type: d.type, sdp: out.join(String.fromCharCode(10))}; };
    const osrd = pc.setRemoteDescription.bind(pc);
    pc.setRemoteDescription = d => osrd(munge(d));
    const osld = pc.setLocalDescription.bind(pc);
    pc.setLocalDescription = d => osld(d && d.sdp ? munge(d) : d);
  }
  return pc;
};
window.RTCPeerConnection.prototype = OrigPC.prototype;
""" % (json.dumps(ice), os.environ.get("ICE_POLICY","relay"), int(os.environ.get("VIDEO_BW_KBPS","0")))

async def main():
    url, seconds, outdir = sys.argv[1], float(sys.argv[2]), sys.argv[3]
    ice = json.loads(os.environ.get("ICE_SERVERS_JSON","[]"))
    want=os.environ.get("ICE_URL_MATCH","turns:");
    def filt(servers):
        out=[{**s,"urls":[u for u in ([s["urls"]] if isinstance(s["urls"],str) else s["urls"]) if want in u]} for s in servers]
        return [s for s in out if s["urls"]]
    ice=[filt(x) for x in ice] if ice and isinstance(ice[0],list) else [filt(ice)]
    os.makedirs(outdir, exist_ok=True)
    frames = []
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path=CHROME, args=["--no-sandbox", "--autoplay-policy=no-user-gesture-required", "--disable-dev-shm-usage"])
        ctx = await b.new_context(ignore_https_errors=False, viewport={"width":1280,"height":800}, user_agent="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", locale="en-US", proxy=({"server":os.environ["PROXY"]} if os.environ.get("PROXY") else None))
        await ctx.add_init_script(init_script(ice))
        pg = await ctx.new_page()
        pg.on("console", lambda m: print("console", m.type, m.text[:200], flush=True))
        target = url + ("&hl=en" if "?" in url else "?hl=en") if "meet.google.com" in url else url
        goto_start = time.time(); goto_deadline = goto_start + min(float(os.environ.get("LOAD_RETRY_SECONDS","600")), max(0, seconds-float(os.environ.get("MUX_UPLOAD_RESERVE_SECONDS","300"))))
        attempt = 0; retry_after = 0
        while True:
            try:
                resp = await pg.goto(target, wait_until="commit", timeout=25000)
                if resp and (resp.status >= 500 or resp.status == 429):
                    try: retry_after = min(float(resp.headers.get("retry-after", 0)), 300)
                    except Exception: retry_after = 0
                    raise Exception(f"HTTP {resp.status} ERR_CONNECTION")
                if resp and resp.status >= 400: raise Exception(f"HTTP {resp.status} fatal")
                break
            except Exception as e:
                print("GOTO FAILED", attempt, e, flush=True); attempt += 1
                if not any(x in str(e) for x in ("Timeout","ERR_NAME_NOT_RESOLVED","ERR_CONNECTION","ERR_TIMED_OUT","ERR_NETWORK","ERR_INTERNET_DISCONNECTED")): raise
                if time.time() >= goto_deadline: raise
                wait_s = max(10, retry_after); retry_after = 0
                if time.time() + wait_s > goto_deadline: raise
                await pg.wait_for_timeout(int(wait_s * 1000))
        elapsed = time.time() - goto_start
        if elapsed > 60:
            seconds = seconds - elapsed
            print("GOTO TOOK", int(elapsed), "s; recording seconds left", int(seconds), flush=True)
        await pg.wait_for_timeout(8000)
        await pg.evaluate("""() => { const n=document.querySelector('#nickname')||document.querySelector('input[type=text]'); if(n){ try{ const setter=Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype,'value').set; setter.call(n,'Guest'); }catch(e){ n.value='Guest'; } n.dispatchEvent(new Event('input',{bubbles:true})); n.dispatchEvent(new Event('change',{bubbles:true})); } }""")
        try:
            await pg.click("#btn_guest", timeout=5000)
        except Exception:
            await pg.evaluate("""() => { const b=document.querySelector('#btn_guest')||[...document.querySelectorAll('button')].find(x=>/join|ask to join|guest|مهمان|ورود/i.test(x.innerText)); if(b) b.click(); }""")
        # wait for room + live tracks; entry state is separate from audio arrival
        state="unknown"; state_since=time.time(); seen_queue=False; refresh_at=time.time()+30; backoff=30
        async def refresh_entry(reason):
            print("ENTRY REFRESH", reason, flush=True)
            try:
                await pg.reload(wait_until="commit", timeout=30000); await pg.wait_for_timeout(8000)
                await pg.evaluate("""() => { const n=document.querySelector('#nickname'); if(n){ const set=Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype,'value').set; set.call(n,'Guest'); n.dispatchEvent(new Event('input',{bubbles:true})); n.dispatchEvent(new Event('change',{bubbles:true})); } const b=document.querySelector('#btn_guest'); if(b) b.click(); }""")
            except Exception as e: print("ENTRY REFRESH FAILED", e, flush=True)
        for i in range(max(45, int(min(seconds, 1800))//2)):
            try:
                info = await pg.evaluate("""() => { const t={v:0,a:0,els:[]}; document.querySelectorAll('video,audio').forEach(el=>{ if(el.srcObject){ el.srcObject.getTracks().forEach(tr=>{ if(tr.readyState==='live') t[tr.kind==='video'?'v':'a']++; }); t.els.push({tag:el.tagName,w:el.videoWidth||0,h:el.videoHeight||0,paused:el.paused,ct:el.currentTime}); } });
                const txt=document.body.innerText||''; t.queue=/queue|waiting|please wait|صف|منتظر|در انتظار/i.test(txt);
                t.room=t.v>0 || /Users\s*\d+|کاربران/.test(txt) || !!document.querySelector('[class*=chat],[class*=board],[class*=whiteboard],[class*=user-list],[class*=participants]');
                t.guest=!!document.querySelector('#btn_guest'); return t; }""")
            except Exception: info={"v":0,"a":0,"els":[],"queue":False,"room":False,"guest":False}
            new_state="room" if info.get("room") else "queue" if info.get("queue") else "entry" if info.get("guest") else "unknown"
            if new_state!=state:
                print("ENTRY STATE", state, "->", new_state, info, flush=True)
                if state=="queue" and new_state!="room" and seen_queue:
                    await refresh_entry("queue disappeared without room"); state="unknown"; state_since=time.time(); seen_queue=False; refresh_at=time.time()+30; backoff=30; continue
                state=new_state; state_since=time.time()
                if state=="queue": seen_queue=True; refresh_at=time.time()+120
                elif state!="room": refresh_at=time.time()+backoff
            if info["a"] and (info["v"] or i>15):
                print("TRACKS", info, flush=True); break
            if state=="room" and time.time()-state_since>30 and not info["a"]:
                print("IN ROOM, NO AUDIO YET", info, flush=True); break
            if state!="room" and time.time()>=refresh_at:
                await refresh_entry(state); state="unknown"; state_since=time.time(); seen_queue=False; backoff=min(backoff*2,240); refresh_at=time.time()+backoff; continue
            await pg.wait_for_timeout(2000)
        else:
            print("NO LIVE TRACKS", info, flush=True)
            print("BODY", (await pg.evaluate("() => document.body.innerText.slice(0,300)")).replace("\n"," | "), flush=True)
            await b.close(); return
        await pg.wait_for_timeout(3000)
        audio_segs=[]
        async def start_audio():
            seg=len(audio_segs); audio_segs.append(seg)
            await pg.evaluate("""() => {
            const tracks=[]; const seen=new Set();
            document.querySelectorAll('video,audio').forEach(el=>{ const s=el.srcObject; if(!s) return;
              s.getAudioTracks().forEach(t=>{ if(t.readyState==='live' && !seen.has(t.id)){seen.add(t.id);tracks.push(t);} }); });
            window.__audioTracks = tracks.length;
            const ac = new AudioContext(); const dest = ac.createMediaStreamDestination(); window.__ac=ac; window.__dest=dest; window.__seen=seen;
            tracks.forEach(t=>{ try{ ac.createMediaStreamSource(new MediaStream([t])).connect(dest); }catch(e){} });
            const stream = dest.stream;
            setInterval(()=>{ ac.resume(); document.querySelectorAll('video,audio').forEach(el=>{ const s2=el.srcObject; if(!s2) return;
              s2.getAudioTracks().forEach(t=>{ if(t.readyState==='live' && !window.__seen.has(t.id)){ window.__seen.add(t.id); try{ ac.createMediaStreamSource(new MediaStream([t])).connect(dest); }catch(e){} console.log('AUDIO TRACK ADDED'); } }); }); }, 2000);
            const rec = new MediaRecorder(stream, {mimeType:'audio/webm;codecs=opus', audioBitsPerSecond:64000});
            window.__parts=[]; rec.ondataavailable=e=>{if(e.data.size)window.__parts.push(e.data);};
            window.__rec=rec; rec.start(1000);
            }""")
            print("AUDIO TRACKS", await pg.evaluate("() => window.__audioTracks"), flush=True)
            audio_file = open(os.path.join(outdir,f"audio-{seg}.webm"),"wb")
            async def on_chunk(src, b64, _f=audio_file):
                _f.write(base64.b64decode(b64)); _f.flush()
            globals()["_on_chunk"]=on_chunk
            try:
                await pg.expose_binding("__chunk", lambda src,b64: globals()["_on_chunk"](src,b64))
            except Exception:
                pass
            await pg.evaluate("""() => { window.__rec.ondataavailable = async e => { if(!e.data.size) return;
                const buf = await e.data.arrayBuffer(); let bin=''; const bytes=new Uint8Array(buf);
                for(let i=0;i<bytes.length;i+=0x8000) bin+=String.fromCharCode.apply(null,bytes.subarray(i,i+0x8000));
                window.__chunk(btoa(bin)); }; }""")
        await start_audio()
        # CDP screencast of full page
        cdp = await ctx.new_cdp_session(pg)
        t0 = time.time()
        async def on_frame(params):
            frames.append((time.time()-t0, None)); open(os.path.join(outdir, f"f{len(frames)-1:05d}.jpg"),"wb").write(base64.b64decode(params["data"]))
            try:
                await cdp.send("Page.screencastFrameAck", {"sessionId": params["sessionId"]})
            except Exception:
                pass
        cdp.on("Page.screencastFrame", lambda params: asyncio.ensure_future(on_frame(params)))
        await cdp.send("Page.startScreencast", {"format":"jpeg","quality":55,"maxWidth":1280,"maxHeight":800,"everyNthFrame":2})
        # stats during recording
        end = time.time() + seconds
        dead = 0; reloaded = False; seen_nonces = {}
        import threading
        def _ntfy():
            try:
                req = urllib.request.Request("https://ntfy.sh/muse-skyroom-8275/raw")
                for line in urllib.request.urlopen(req, timeout=3600):
                    globals().setdefault("_ntfy_queue", []).append(line.decode().strip())
            except Exception as e:
                print("NTFY ERR", e, flush=True)
        threading.Thread(target=_ntfy, daemon=True).start()
        while time.time() < end:
            await pg.wait_for_timeout(5000)
            try:
                alive = await pg.evaluate("""() => { let live=0; document.querySelectorAll('video,audio').forEach(el=>{ const s=el.srcObject; if(s) s.getTracks().forEach(t=>{ if(t.readyState==='live' && !el.paused) live++; }); });
                    const m=document.body.innerText.match(/Users[ ]*(\d+)/); const op=!!document.querySelector('[class*=operator],[class*=owner],[class*=admin],[title*=operator i],[title*=owner i]'); return {live, operator: op, users: m?parseInt(m[1]):99, ended: document.body.innerText.includes('session is not started')}; }""")
            except Exception:
                alive = {"live":0,"ended":False}
            # control channel: ntfy.sh topic (instant push)
            cmds = []
            for raw in globals().pop("_ntfy_queue", []):
                cmd = verify_control(raw, os.environ.get("CONTROL_KEY",""),
                                     time.time(), seen_nonces)
                if cmd is not None:
                    cmds.append(cmd)
                else:
                    print("CONTROL rejected unsigned", flush=True)
            for cmd in cmds:
                print("CONTROL:", cmd, flush=True)
                if cmd == "leave":
                    print("CONTROL leave, stopping", flush=True); globals()["_leave"]=True; break
                if cmd.startswith("js "):
                    try:
                        print("JS RESULT", await pg.evaluate(cmd[3:]), flush=True)
                    except Exception as e:
                        print("JS ERR", e, flush=True)
                if cmd.startswith("chat "):
                    msg = cmd[5:]
                    try:
                        await pg.evaluate("""(msg) => { const box=document.querySelector('textarea, input[type=text]'); if(box){ box.focus(); document.execCommand('insertText', false, msg); box.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true})); } }""", msg)
                    except Exception as e:
                        print("CHAT ERR", e, flush=True)
            if globals().get("_leave"): break
            if alive["live"] > 0 and not alive["ended"]:
                dead = 0; reloaded = False
            else:
                dead += 1
                print(f"DEAD check {dead} {alive}", flush=True)
                if dead == 6 and not reloaded:
                    print("RELOADING page", flush=True); reloaded = True
                    try:
                        await pg.reload(wait_until="commit", timeout=30000)
                        await pg.wait_for_timeout(8000)
                        await pg.evaluate("""() => { const n=document.querySelector('#nickname'); if(n){ const set=Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype,'value').set; set.call(n,'Guest'); n.dispatchEvent(new Event('input',{bubbles:true})); n.dispatchEvent(new Event('change',{bubbles:true})); } const b=document.querySelector('#btn_guest'); if(b) b.click(); }""")
                        await pg.wait_for_timeout(5000)
                        await start_audio()
                    except Exception as e:
                        print("RELOAD ERR", e, flush=True)
                if (alive["ended"] and dead >= 6) or (alive.get("users",99) <= 3 and not alive.get("operator") and dead >= 60):
                    print("SESSION CLOSED, stopping recording", flush=True)
                    break
            try:
                stats = await pg.evaluate("""async () => { const out=[]; for(const pc of window.__pcs){ try{ const s=await pc.getStats(); s.forEach(r=>{ if(r.type==='inbound-rtp') out.push({kind:r.kind,bytes:r.bytesReceived,frames:r.framesDecoded,packets:r.packetsReceived,lost:r.packetsLost,audioLevel:r.audioLevel}); }); }catch(e){} } return out; }""")
            except Exception:
                stats = []
            print(f"t={time.time()-t0:.0f}s frames={len(frames)} stats={stats}", flush=True)
        await cdp.send("Page.stopScreencast")
        try:
            await asyncio.wait_for(pg.evaluate("() => { try{window.__rec.stop()}catch(e){} }"), timeout=10)
            await pg.wait_for_timeout(2000)
        except Exception as e:
            print("STOP ERR", e, flush=True)
        pass  # audio segments flushed per chunk
        await b.close()
    # write frames + concat list
    print(f"FRAMES total={len(frames)} span={frames[-1][0] if frames else 0:.1f}s", flush=True)
    lines=[]
    for i,(ts,data) in enumerate(frames):
        name=f"f{i:05d}.jpg"
        dur = (frames[i+1][0]-ts) if i+1 < len(frames) else 0.5
        lines.append(f"file '{name}'\nduration {max(dur,0.04):.3f}")
    if frames:
        lines.append(f"file 'f{len(frames)-1:05d}.jpg'")
    with open(os.path.join(outdir,"frames.txt"),"w") as f:
        f.write("\n".join(lines))
    out = os.path.join(outdir,"full.mp4")
    segs=sorted([f for f in os.listdir(outdir) if f.startswith("audio-") and f.endswith(".webm")])
    if len(segs)>1:
        with open(os.path.join(outdir,"audio.txt"),"w") as f: f.write("\n".join(f"file '{x}'" for x in segs))
        subprocess.run(["ffmpeg","-y","-v","error","-f","concat","-safe","0","-i",os.path.join(outdir,"audio.txt"),"-c","copy",os.path.join(outdir,"audio.webm")])
    elif segs:
        os.rename(os.path.join(outdir,segs[0]),os.path.join(outdir,"audio.webm"))
    r = subprocess.run(["ffmpeg","-y","-v","error","-f","concat","-safe","0","-i",os.path.join(outdir,"frames.txt"),
                        "-i",os.path.join(outdir,"audio.webm"),
                        "-vf","fps=10,format=yuv420p","-af","apad","-shortest","-c:v","libx264","-preset","veryfast","-c:a","aac",out],
                       capture_output=True, text=True)
    print("FFMPEG", r.returncode, r.stderr[-500:], flush=True)
    if os.path.exists(out):
        vol = subprocess.run(["ffmpeg","-i",out,"-af","volumedetect","-f","null","-"],capture_output=True,text=True).stderr
        print([l.strip() for l in vol.splitlines() if "volume" in l], flush=True)
        print("SAVED", out, os.path.getsize(out), flush=True)
if __name__ == "__main__":
    asyncio.run(main())
