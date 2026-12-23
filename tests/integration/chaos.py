"""Random client behaviour with a unique marker per request: an answer without its own marker, a
lost answer, a 5xx or a leaked in-flight count fails the run. Usage: chaos.py HOST PORT SECONDS CLIENTS [SEED]"""
import asyncio,random,sys,time,collections,urllib.request,h2.connection,h2.events,h2.config
H,P,SECS,N=sys.argv[1],int(sys.argv[2]),float(sys.argv[3]),int(sys.argv[4])
C=collections.Counter(); bad=[]; end=time.time()+SECS; R=random.Random(int(sys.argv[5]) if len(sys.argv)>5 else 1); seq=0
def uid():
    global seq; seq+=1; return 'u%08dz'%seq
async def resp(r):
    st=await r.readuntil(b'\r\n\r\n'); code=int(st.split()[1]); low=st.lower()
    if b'transfer-encoding: chunked' in low:
        b=b''
        while True:
            n=int((await r.readline()).strip(),16); d=await r.readexactly(n+2)
            if n==0: return code,st,b
            b+=d[:-2]
    n=int(low.split(b'content-length:')[1].split(b'\r\n')[0]) if b'content-length:' in low else 0
    return code,st,await r.readexactly(n)
def check(u,code,b,kind):
    C['%s %d'%(kind,code)]+=1
    if code==200 and u.encode() not in b: bad.append((kind,u,b[:300]))
async def h1():
    while time.time()<end:
        try: r,w=await asyncio.open_connection(H,P)
        except OSError: C['h1 connect fail']+=1; await asyncio.sleep(.05); continue
        try:
            for _ in range(R.randint(1,30)):
                u=uid(); k=R.random(); hd='Host: x\r\nX-Mark: %s\r\n'%u
                if k<.25: m='GET /echo HTTP/1.1\r\n'+hd+'\r\n'
                elif k<.35: m='POST /echo HTTP/1.1\r\n'+hd+'Content-Length: 5\r\n\r\nhello'
                elif k<.42: m='POST /echo HTTP/1.1\r\n'+hd+'Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n'
                elif k<.5: m='GET /shared/%s HTTP/1.1\r\n'%u+hd+'\r\n'
                elif k<.6:
                    us=[u]+[uid() for _ in range(3)]
                    w.write(''.join('GET /echo HTTP/1.1\r\nHost: x\r\nX-Mark: %s\r\n\r\n'%x for x in us).encode())
                    for x in us: c,_,b=await asyncio.wait_for(resp(r),8); check(x,c,b,'pipe')
                    continue
                elif k<.85:   # abort around the time the answer arrives
                    w.write(('GET /echo HTTP/1.1\r\n'+hd+'\r\n').encode()); await asyncio.sleep(R.choice([0,0,.0002,.0005,.001,.002])); C['h1 abort']+=1
                    if R.random()<.5: w.transport.abort()
                    break
                elif k<.88: w.write(b'GET /big HTTP/1.1\r\nHost: x\r\n\r\n'); await r.read(5000); C['big abort']+=1; w.transport.abort(); break
                elif k<.9: w.write(b'GET /sse HTTP/1.1\r\nHost: x\r\n\r\n'); await r.read(200); C['sse abort']+=1; break
                elif k<.93: w.write(b'POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 50\r\n\r\nabc'); await asyncio.sleep(.001); C['body abort']+=1; break
                elif k<.95: w.write(R.randbytes(200)); await r.read(500); C['garbage']+=1; break
                else:
                    for ch in ('GET /echo HTTP/1.1\r\n',hd,'\r\n'): w.write(ch.encode()); await asyncio.sleep(.002)
                    m=''
                if m: w.write(m.encode())
                c,_,b=await asyncio.wait_for(resp(r),8); check(u,c,b,'h1')
        except asyncio.TimeoutError: C['TIMEOUT h1']+=1; bad.append(('timeout',u,b''))
        except (OSError,asyncio.IncompleteReadError): C['h1 closed']+=1
        finally: w.close()
async def h2c():
    while time.time()<end:
        try: r,w=await asyncio.open_connection(H,P)
        except OSError: await asyncio.sleep(.05); continue
        c=h2.connection.H2Connection(h2.config.H2Configuration(header_encoding='utf-8')); c.initiate_connection(); w.write(c.data_to_send())
        live={}; bodies={}; codes={}; n=0; quit=R.randint(5,120)
        try:
            while time.time()<end:
                while len(live)<8 and n<quit:
                    u=uid(); s=c.get_next_available_stream_id(); n+=1; live[s]=u; bodies[s]=b''
                    c.send_headers(s,[(':method','GET'),(':scheme','http'),(':authority','x'),(':path','/echo'),('x-mark',u)],end_stream=True)
                    if R.random()<.15: c.reset_stream(s); live.pop(s); C['h2 reset']+=1
                w.write(c.data_to_send())
                if n>=quit: 
                    if R.random()<.6: C['h2 abort']+=1; break
                    if not live: break
                d=await asyncio.wait_for(r.read(65536),8)
                if not d: C['h2 closed']+=1; break
                for ev in c.receive_data(d):
                    s=getattr(ev,'stream_id',None)
                    if isinstance(ev,h2.events.ResponseReceived): codes[s]=int(dict(ev.headers)[':status'])
                    elif isinstance(ev,h2.events.DataReceived):
                        c.acknowledge_received_data(ev.flow_controlled_length,s)
                        if s in live: bodies[s]+=ev.data
                    elif isinstance(ev,h2.events.StreamEnded) and s in live: check(live.pop(s),codes[s],bodies.pop(s),'h2')
                    elif isinstance(ev,h2.events.StreamReset): live.pop(s,None); C['h2 srv reset']+=1
                w.write(c.data_to_send())
        except asyncio.TimeoutError: C['TIMEOUT h2']+=1; bad.append(('timeout h2',str(live),b''))
        except OSError: C['h2 oserror']+=1
        finally: w.close()
async def main(): await asyncio.gather(*[h1() for _ in range(N)],*[h2c() for _ in range(N//4)])
asyncio.run(main()); print(dict(sorted(C.items()))); print('MISMATCHES/TIMEOUTS',len(bad),bad[:3])
time.sleep(1.5)
gauges=dict(l.split(' ') for l in urllib.request.urlopen('http://%s:9090/metrics'%H,timeout=5).read().decode().splitlines() if l.startswith(('oxide_gateway_in_flight ','oxide_gateway_active_connections ')))
print(gauges)
errors=sum(n for k,n in C.items() if k.split()[-1].startswith('5'))
print('5xx answers:',errors)
sys.exit(1 if bad or errors or gauges['oxide_gateway_in_flight']!='0' or not C['h1 200'] else 0)
