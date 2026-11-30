import pathlib,subprocess,sys
mode=sys.argv[1]
args=[sys.executable,'-B','D:\\hc\\userFeedback\\cache\\complete-selected21-20261201-r1\\run_cbor_contract_r2.py',mode,'D:\\hc\\userFeedback\\cache\\security-scheduled30-20261130-r1\\evaluation\\uid12847\\replay-source',str(pathlib.Path(__file__).parent)]
raise SystemExit(subprocess.call(args))
