import json,warnings
warnings.simplefilter('ignore',DeprecationWarning)
from cbor2 import decoder,encoder
results=[]
for encoded in ['f7','e0','d917706548656c6c6f']:
    try:
        decoded=decoder.loads(bytes.fromhex(encoded));actual=encoder.dumps(decoded).hex();error=None
    except Exception as ex:actual=None;error=type(ex).__name__
    results.append({'input':encoded,'round_trip':actual,'error':error,'passed':actual==encoded})
print(json.dumps(results))
raise SystemExit(0 if all(x['passed'] for x in results) else 1)
