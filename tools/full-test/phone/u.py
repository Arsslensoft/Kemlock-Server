import sys,time,re,subprocess,xml.etree.ElementTree as ET
import uiautomator2 as u2
D=__import__('os').path.expanduser('~/.cache/klavidor-sim');P='com.arsslensoft.klavidor'
d=u2.connect('emulator-5556')
def sh(*a,b=False):
    r=subprocess.run(['adb','-s','emulator-5556',*a],capture_output=True,timeout=40).stdout;return r if b else r.decode('utf8','replace')
def nodes():
    o=[]
    for e in ET.fromstring(d.dump_hierarchy()).iter('node'):
        a=e.attrib;t=(a.get('content-desc') or a.get('text') or '').strip();h=a.get('hint','')
        if a.get('package') in('com.android.systemui','com.google.android.inputmethod.latin'):continue
        c=a['class'].split('.')[-1];b=list(map(int,re.findall(r'-?\d+',a['bounds'])))
        if t or h or c in('EditText','Switch','CheckBox'):o.append(dict(t=t,h=h,c=c,b=b,on=a.get('checked')=='true' or a.get('selected')=='true',off=a.get('enabled')=='false',k=a.get('clickable')=='true'))
    return o
def lab(n):return n['t'].replace('\n',' | ')+((' ~'+n['h'].split('\n')[0]) if n['h'] and n['h']!=n['t'] else '')
def find(s,i=None,ed=False):
    N=[n for n in nodes() if (not ed or n['c']=='EditText')];l=s.lower();k=lambda n:(lab(n) if not ed else n['h'] or n['t']).lower()
    for f in(lambda n:k(n)==l,lambda n:k(n).split(' | ')[0].split('\n')[0]==l,lambda n:k(n).startswith(l),lambda n:l in k(n)):
        m=[n for n in N if f(n)]
        if m:
            m.sort(key=lambda n:(not n['k'],n['off']));return m[i if i is not None and i<len(m) else 0]
def mid(n):return (n['b'][0]+n['b'][2])//2,(n['b'][1]+n['b'][3])//2
TAP=0
def tapn(n):
    global TAP;TAP=int(time.time()*1000)
    x,y=mid(n)
    if n['c']=='Switch':x=n['b'][2]-70
    sh('shell',f'input tap {int(x)} {int(y)}');time.sleep(.7)
def kb():return 'mInputShown=true' in sh('shell','dumpsys','input_method')
def typ(t):
    for i in range(0,len(t),40):
        q=t[i:i+40].replace(' ','%s');sh('shell',"input text '"+q.replace("'","'\\''")+"'");time.sleep(.12)
def bio():return 'BiometricPrompt' in sh('shell','dumpsys','window')
def run(c,a):
    if c=='l':print('  ‖ '.join((lab(n)[:220]+('*' if n['on'] else '')+(' (off)' if n['off'] else '')) for n in nodes()))
    elif c=='ls':[print(n['c'][:9],n['b'],'on' if n['on'] else '','off' if n['off'] else '',lab(n)[:160]) for n in nodes()]
    elif c=='tap':
        n=find(a[0],int(a[1]) if len(a)>1 else None)
        if n:tapn(n)
        else:print('!! NOT FOUND',a[0])
    elif c=='btn':
        m=[n for n in nodes() if n['c']=='Button' and lab(n).lower().split(' | ')[0]==a[0].lower() and not n['off']]
        if m:tapn(m[-1])
        else:print('!! no button',a[0])
    elif c=='to':
        for i in range(14):
            n=find(a[0])
            if n and n['b'][3]<2080 and n['b'][3]-n['b'][1]>20:break
            sh('shell','input swipe 540 1600 540 1000 200');time.sleep(.45)
        else:print('!! not reached',a[0])
        time.sleep(.4)
    elif c=='fill':
        n=find(a[0],ed=True)
        if n and mid(n)[1]>1350 and kb():
            sh('shell','input keyevent 4');time.sleep(.5);n=find(a[0],ed=True)
        if not n:print('!! NO FIELD',a[0]);return
        tapn(n);(sh('shell','input keyevent 123 '+' '.join(['67']*(len(n['t'])+1))) if n['t'] else 0);typ(a[1])
    elif c=='now':print(TAP)
    elif c=='hide':
        if kb():sh('shell','input keyevent 4');time.sleep(.5)
    elif c=='type':typ(a[0])
    elif c=='xy':sh('shell',f'input tap {int(a[0])} {int(a[1])}');time.sleep(.6)
    elif c=='long':
        n=find(a[0]);n and sh('shell','input swipe %d %d %d %d 700'%(*map(int,mid(n)),*map(int,mid(n))));time.sleep(.6)
    elif c=='key':sh('shell','input keyevent '+a[0]);time.sleep(.5)
    elif c=='back':sh('shell','input keyevent 4');time.sleep(.7)
    elif c=='up':sh('shell','input swipe 540 1700 540 700 250');time.sleep(.5)
    elif c=='down':sh('shell','input swipe 540 700 540 1700 250');time.sleep(.5)
    elif c=='top':
        for _ in range(4):sh('shell','input swipe 540 600 540 1900 90')
        time.sleep(.6)
    elif c=='in':
        run('open',[])
        for _ in range(3):
            if bio():run('finger',[])
            t=' '.join(n['t'] for n in nodes())
            if ('Vault locked' in t or 'Coffre verrouillé' in t) and not bio():run('tap',['Déverrouiller par biométrie' if 'Coffre verrouillé' in t else 'Unlock with biometrics']);time.sleep(1)
            elif not bio():break
    elif c=='sleep':time.sleep(float(a[0]))
    elif c=='finger':
        for _ in range(10):
            if bio():break
            time.sleep(.4)
        else:print('(no prompt)');return
        time.sleep(.6);sh('emu','finger','touch','1');time.sleep(.6);sh('emu','finger','remove');time.sleep(2)
    elif c=='open':sh('shell','am start -n com.arsslensoft.klavidor/.MainActivity');time.sleep(3)
    elif c=='restart':sh('shell','am force-stop '+P);time.sleep(1);run('open',[]);time.sleep(3)
    elif c=='go':
        for _ in range(6):
            n=[x for x in nodes() if x['t'].split('\n')[0]==a[0] and x['b'][1]>2050 and x['b'][2]-x['b'][0]<260]
            if n:tapn(n[0]);return
            if P not in sh('shell','dumpsys','window','displays').split('mCurrentFocus',1)[-1][:120]:run('open',[])
            else:sh('shell','input keyevent 4')
            time.sleep(.9)
        print('!! cannot reach tab',a[0])
    elif c=='shot':
        import glob,os
        from PIL import Image
        w=D+'/tmp/shot';[os.remove(f) for f in glob.glob(w+'/*.png')]
        subprocess.run(['adb','-s','emulator-5556','emu','screenrecord','screenshot',w],capture_output=True,timeout=30)
        f=glob.glob(w+'/*.png');f and Image.open(f[0]).convert('RGB').resize((432,960)).save(f'{D}/shots/{a[0]}.png') or None
        if not f:print('!! no shot')
    else:print('??',c)
cur=[]
for x in sys.argv[1:]+['--']:
    if x=='--':
        if cur:
            try:run(cur[0],cur[1:])
            except Exception as e:print('ERR',cur,str(e)[:160])
        cur=[]
    else:cur.append(x)
