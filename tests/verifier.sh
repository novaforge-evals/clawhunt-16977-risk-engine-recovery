#!/usr/bin/env bash
set -eo pipefail
umask 077
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ws="$here/../workspace"
[[ "$here" != /tests ]] || ws=/app/workspace
report=''
reward=/logs/verifier/reward.txt
tmp=''
bad=0
success=0
while (($#)); do
  if (($#<2)) || [[ -z "$2" || "$2" == --* ]]; then bad=1; shift; continue; fi
  case "$1" in
    --workspace) ws="$2";;
    --report) report="$2";;
    --reward) reward="$2";;
    *) bad=1; shift; continue;;
  esac
  shift 2
done
dest=$(dirname "$reward")
publish() {
  local stage
  stage=$(mktemp "$dest/.reward.XXXXXXXX") || return 2
  printf '%s\n' "$1" >"$stage" && chmod 644 "$stage" && mv -f "$stage" "$reward" && [[ $(cat "$reward") == "$1" ]]
}
cleanup() {
  local rc=$?
  trap - EXIT
  if [[ -n "$tmp" ]]; then rm -rf -- "$tmp" || rc=2; fi
  if [[ "$reward" == */reward.txt || "$reward" == reward.txt ]]; then rm -f "$dest/reward.json" || rc=2; fi
  if ((rc!=0 || !success)); then publish 0.0 || exit 2; [[ $rc != 0 ]] || rc=1; fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
mkdir -p "$dest"
if [[ "$here" == /tests ]]; then
  [[ $EUID == 0 && "$reward" == /logs/verifier/reward.txt ]]
  chown root:root "$dest" "$here"
  chmod 755 "$dest"
  chmod 700 "$here"
fi
publish 0.0
if [[ "$reward" == */reward.txt || "$reward" == reward.txt ]]; then rm -f "$dest/reward.json"; fi
set -u
(( !bad )) || exit 2
ws=$(cd "$ws" && pwd)
tmp=$(mktemp -d)
python_bin="${PYTHON_BIN:-python3}"
env -i PATH="$PATH" HOME="$tmp" TMPDIR="$tmp" PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 RISK_TARGET_WORKSPACE="$ws" \
 "$python_bin" -I -B - "$here" "$tmp" "$report" <<'PY'
import datetime as dt,hashlib,json,os,signal,subprocess,sys
from pathlib import Path
here,tmp,dest=map(Path,sys.argv[1:])
def now(): return dt.datetime.now(dt.timezone.utc).isoformat()
manifest=(here/"suite.v1.json").read_bytes()
def check():
    return manifest==(here/"suite.v1.json").read_bytes() and all(
        not (here/n).is_symlink() and hashlib.sha256((here/n).read_bytes()).hexdigest()==h
        for n,h in json.loads(manifest).items())
if not check(): sys.exit("Verifier integrity mismatch")
if here==Path("/tests"):
    # Runs inside the actual mount namespace; capture evidence before grading even a baseline.
    probe="""
import json,os,sqlite3,tempfile
from pathlib import Path
assert os.geteuid()!=0 and not os.access('/logs/verifier',os.W_OK)
assert not os.access('/tests',os.W_OK)
with tempfile.TemporaryDirectory(dir='/app/workspace') as d: pass
with tempfile.TemporaryDirectory(dir='/app/data') as d:
    f=Path(d)/'probe.db'
    c=sqlite3.connect(f)
    assert c.execute('PRAGMA journal_mode=wal').fetchone()[0]=='wal'
    c.execute('CREATE TABLE probe(n INTEGER)')
    assert Path(str(f)+'-wal').is_file()
    c.close()
print(json.dumps(dict(uid=os.geteuid(),workspace=True,data=True,wal=True,reward_writable=False)))
"""
    result=subprocess.check_output([sys.executable,"-I","-B","-c",probe],user="app",group="app",extra_groups=[],cwd="/",text=True)
    print("Mounted-path probe:",result.strip(), "verifier uid:",os.geteuid(), "initial reward:",Path("/logs/verifier/reward.txt").read_text().strip(),flush=True)
start=now()
out=tmp/"result.json"
p=subprocess.Popen([sys.executable,"-I","-B",str(here/"grade.py"),str(out)],cwd=tmp,start_new_session=True)
try:
    rc=p.wait(timeout=240)
except subprocess.TimeoutExpired:
    os.killpg(p.pid,signal.SIGKILL)
    p.wait()
    rc=124
if not check(): sys.exit("Verifier integrity mismatch")
result=json.loads(out.read_text()) if out.exists() else {}
events=result.get("events",[])
ok=rc==0 and result.get("ok") is True and result.get("exact") is True
failed={e["nodeid"] for e in events if e["status"]=="failed"}
skipped={e["nodeid"] for e in events if e["status"]=="skipped"}
errors={e["nodeid"] for e in events if e["status"]=="failed" and e["phase"]!="call"}
passed={e["nodeid"] for e in events if e["phase"]=="call"}-failed-skipped
if sys.argv[3]:
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(dict(started_at_utc=start,finished_at_utc=now(),exit_code=0 if ok else rc or 1,
        reward=float(ok),passed_tests=len(passed),failed_tests=len(failed-errors),error_tests=len(errors),
        skipped_tests=len(skipped),status="PASSED" if ok else "FAILED"),indent=2)+"\n")
sys.exit(0 if ok else rc or 1)
PY
publish 1.0
success=1
