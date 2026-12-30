"""Generate a fresh offline validation receipt from real test results."""
import datetime, hashlib, io, json, platform, sys, unittest
from pathlib import Path
import cryptography
ROOT=Path(__file__).resolve().parent
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
suite=unittest.defaultTestLoader.discover(str(ROOT/"tests"))
buffer=io.StringIO()
result=unittest.TextTestRunner(stream=buffer,verbosity=2).run(suite)
denominator=result.testsRun
report={
    "schema":"optimus.deployment-authority.lab-receipt.v1",
    "evaluated_at_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "status":"PASS" if result.wasSuccessful() and denominator==45 else "FAIL",
    "python":platform.python_version(),
    "cryptography":cryptography.__version__,
    "tests_total":denominator,
    "tests_passed":denominator-len(result.failures)-len(result.errors)-len(result.skipped),
    "tests_failed":len(result.failures),"tests_error":len(result.errors),"tests_skipped":len(result.skipped),
    "scope":"synthetic inputs with actual Ed25519 verification, local SQLite",
    "physical_google_test":False,"actual_cloud_deployment":False,
    "provider_api_calls_by_lab":0,"production_signatures":0,
    "source_sha256":{str(p.relative_to(ROOT)):sha(p) for p in (ROOT/"guard.py",ROOT/"tests/test_guard.py",ROOT/"tests/test_wire.py")},
    "red_baseline":{"initial_tests":36,"initial_failures":36,"wire_tests":7,"wire_failures":1},
    "limits":["trusted injected context and policy","local state; no rollback-resistant distributed storage","no platform integration or independent audit"]
}
print(buffer.getvalue(),file=sys.stderr,end="")
print(json.dumps(report,indent=2))
sys.exit(0 if report["status"]=="PASS" else 1)
