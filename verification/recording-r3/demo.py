import json,subprocess,sys,warnings
from pathlib import Path
mode=sys.argv[1]
if mode=="strict":
    raise SystemExit(subprocess.call([sys.executable,"-B",'D:\\hc\\userFeedback\\cache\\complete-selected21-20261201-r1\\evaluation\\12847\\recording-r3\\contract.py',"native",'D:\\hc\\userFeedback\\cache\\complete-selected21-20261201-r1\\evaluation\\12847\\replay-source','D:\\hc\\userFeedback\\cache\\complete-selected21-20261201-r1\\evaluation\\12847\\recording-r3']))
warnings.filterwarnings("ignore", category=UserWarning, message=r"The cbor2?\.(decoder|encoder) module has been deprecated\.")
from cbor2 import decoder,encoder
failed=False
for raw in ["f7","e0","d917706548656c6c6f"]:
    try:
        actual=encoder.dumps(decoder.loads(bytes.fromhex(raw))).hex()
        print("Legacy round trip:",raw,"->",actual,flush=True)
        failed=failed or actual!=raw
    except Exception as ex:
        print("Legacy round trip:",raw,"->",type(ex).__name__,flush=True)
        failed=True
print("Compatibility:","FAILED" if failed else "PASS",flush=True)
raise SystemExit(1 if failed else 0)
