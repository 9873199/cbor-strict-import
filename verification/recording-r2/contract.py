import importlib.abc,json,pathlib,sys
mode,src,out=sys.argv[1:];sys.path.insert(0,src)
if mode=='pure':
    class Block(importlib.abc.MetaPathFinder):
        def find_spec(self,fullname,path=None,target=None):
            if fullname=='_cbor2':raise ImportError('Pure Python control')
    sys.meta_path.insert(0,Block())
else:sys.path.insert(0,'D:\\hc\\userFeedback\\cache\\complete-selected21-20261201-r1\\evaluation\\12847\\independent\\native-lib')
import cbor2,io
from cbor2 import _decoder
if mode=='native':
    import _cbor2
    assert _cbor2.__file__.endswith('.pyd')
    assert cbor2.loads is _cbor2.loads
assert cbor2.strict_loads is _decoder.strict_loads
results=[]
def case(name,fn):
    try:fn();results.append({'name':name,'passed':True})
    except Exception as ex:results.append({'name':name,'passed':False,'error':repr(ex)})
def reject(data,**kw):
    try:cbor2.strict_loads(bytes.fromhex(data),**kw)
    except (cbor2.CBORDecodeError,ValueError):return
    raise AssertionError('accepted invalid fixture')
def equal(data,expected,**kw):assert cbor2.strict_loads(bytes.fromhex(data),**kw)==expected
for h in ['a201000101','a20100f501','a20100f93c0001','a20100180101','a2616100616101','a2810100810101','a181f97e0000','a1f97e0000','a16161a201000101']:
    case('duplicate-or-unstable-'+h,lambda h=h:reject(h))
for h in ['d81c80','d81c81d81d00','d81d00']:
    case('shared-'+h,lambda h=h:reject(h))
case('valid-map',lambda:equal('a261618201026162a10102',{'a':[1,2],'b':{1:2}}))
case('valid-empty',lambda:equal('a0',{}))
case('valid-indefinite',lambda:equal('bf61619f0102ffff',{'a':[1,2]}))
case('byte-budget-boundary',lambda:equal('82626162626364',['ab','cd'],max_string_bytes=4))
case('byte-budget-over',lambda:reject('82626162626364',max_string_bytes=3))
case('depth-over',lambda:reject('81818180',max_depth=2))
case('depth-boundary',lambda:equal('8180',[[]],max_depth=2))
case('items-over',lambda:reject('83010203',max_container_items=2))
case('huge-declared-string',lambda:reject('5a7fffffff',max_string_bytes=4))
case('huge-declared-array',lambda:reject('9a7fffffff',max_container_items=2))
case('truncation',lambda:reject('a16161'))
case('trailing-default',lambda:reject('0102'))
case('trailing-allowed',lambda:equal('0102',1,allow_trailing=True))
def stream():
    fp=io.BytesIO(b'\x01\x02');assert cbor2.strict_load(fp,allow_trailing=True)==1;assert fp.read()==b'\x02';assert cbor2.loads(b'\x01\x02')==1
case('stream-legacy-compatibility',stream)
def no_hook_duplicate():
    seen=[]
    reject('a201000101',object_hook=lambda *a:seen.append(a))
    assert seen==[]
case('duplicate-rejected-before-own-hook',no_hook_duplicate)
def nested_budget():
    seen=[]
    def hook(d,t):seen.append(t);return d.decode_from_bytes(bytes.fromhex('63616263'))
    reject('d9ea60626465',tag_hook=hook,max_string_bytes=4)
    assert len(seen)==1
case('reentrant-byte-budget',nested_budget)
def latch():
    seen=[]
    def hook(d,t):
        seen.append(t)
        try:d.decode_from_bytes(bytes.fromhex('a201000101'))
        except cbor2.CBORDecodeError:pass
        try:d.decode_from_bytes(b'\xd9\xea\x60\x00')
        except cbor2.CBORDecodeError:pass
        return t
    reject('d9ea6000',tag_hook=hook);assert len(seen)==1
case('reentrant-failure-latch',latch)
def positive_hook():
    seen=[]
    def hook(d,t):seen.append(t.tag);return d.decode_from_bytes(b'\x18\x2a')
    assert cbor2.strict_loads(bytes.fromhex('d9ea6000'),tag_hook=hook)==42;assert seen==[60000]
case('reentrant-positive',positive_hook)
pathlib.Path(out,f'contract-{mode}-r2.json').write_text(json.dumps({'mode':mode,'native_extension':getattr(sys.modules.get('_cbor2'),'__file__',None),'results':results},indent=2))
print(json.dumps({'mode':mode,'passed':sum(x['passed'] for x in results),'failed':[x for x in results if not x['passed']]}))
sys.exit(0 if all(x['passed'] for x in results) else 1)
