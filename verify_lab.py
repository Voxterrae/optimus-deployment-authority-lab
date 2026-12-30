"""Run offline regression and adapter tests, emit measured receipt."""
import datetime, hashlib, io, json, platform, sys, unittest
from pathlib import Path
import cryptography
ROOT=Path(__file__).resolve().parent
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def run(pattern):
    suite=unittest.defaultTestLoader.discover(str(ROOT/"tests"),pattern=pattern)
    buf=io.StringIO()
    result=unittest.TextTestRunner(stream=buf,verbosity=2).run(suite)
    print(buf.getvalue(),file=sys.stderr,end="")
    return dict(total=result.testsRun,passed=result.testsRun-len(result.failures)-len(result.errors)-len(result.skipped),
                failures=len(result.failures),errors=len(result.errors),skipped=len(result.skipped))
# Suite partition: old suites 38 + 7, adapter 43.
guard=run("test_guard.py"); wire=run("test_wire.py"); adapter=run("test_adapter.py")
parts=(guard,wire,adapter)
total={k:sum(p[k] for p in parts) for k in guard}
ok=total==dict(total=88,passed=88,failures=0,errors=0,skipped=0) and adapter["total"]==43 and guard["total"]+wire["total"]==45
report={
    "schema":"optimus.deployment-authority.lab-receipt.v2",
    "evaluated_at_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "status":"PASS" if ok else "FAIL",
    "python":platform.python_version(),"cryptography":cryptography.__version__,
    "tests":total, "regression_guard":guard,"regression_wire":wire,"new_adapter":adapter,
    "scope":"synthetic inputs with actual Ed25519 verification, SQLite transaction and signed simulated deployment receipts",
    "production_validation":False,"physical_x270_validation":False,"google_validation":False,
    "actual_cloud_deployment":False,"provider_api_calls_by_lab":0,"production_signatures":0,
    "source_sha256":{str(p.relative_to(ROOT)):sha(p) for p in [ROOT/"guard.py",ROOT/"adapter.py",ROOT/"verify_lab.py",ROOT/"demo.py",*sorted((ROOT/"tests").glob("test_*.py"))]},
    "baseline_source":"https://github.com/Voxterrae/optimus-deployment-authority-lab/tree/893cc2f15f44f30aeb53ead3a10c31bd67caad69",
    "red_baseline":{"initial_adapter_cases":30,"failures":12,"errors":0,"legacy_entrypoint_regression_failures":1},
    "limits":["trusted injected identity and time","local state; no rollback-resistant distributed storage","same-transaction simulated effect, no real provider or remote reconciliation","no independent audit or OS-level isolation demonstration"]
}
print(json.dumps(report,indent=2))
sys.exit(0 if ok else 1)
