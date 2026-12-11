#!/usr/bin/env bash
# Exercise the actual CLI in a fresh network namespace; never alter host routing.
set -euo pipefail
[[ $EUID -eq 0 ]] || exit 1
candidate=$(readlink -f "${1:?provide candidate binary}")
unshare --net -- python3 - "$candidate" <<'PY'
import json, os, pathlib, subprocess, sys, tempfile
binary=sys.argv[1]
def run(*args):
    return subprocess.check_output(args, text=True).strip()
links=json.loads(run('ip','-j','link','show'))
assert len(links)==1 and links[0]['ifname']=='lo', 'Refusing non-isolated namespace'
run('sysctl','-w','net.ipv4.ip_forward=0')
with tempfile.TemporaryDirectory(prefix='nd-guard-startup-') as temp:
    path=pathlib.Path(temp)
    old={'forwardingGuards':[{'name':'Committed','ingress':'lan0','destination':'198.18.0.0/24','egress':'wan1'}]}
    proposed={'forwardingGuards':[{'name':'Proposed','ingress':'lan0','destination':'198.19.0.0/24','egress':'wan2'}]}
    # Simulate a crash during Keep after config.json was written, before the
    # pending journal was removed. Previous remains the recovery baseline.
    (path/'config.json').write_text(json.dumps(proposed))
    marker=path/'undo-ran'
    undo='import subprocess,pathlib; s=subprocess.check_output(["nft","list","table","inet","natdeck_guard"],text=True); assert "198.18.0.0/24" in s and "198.19.0.0/24" in s; pathlib.Path('+repr(str(marker))+').write_text("protected before undo")'
    journal={'previous':old,'proposed':proposed,'undo':[{'args':['python3','-c',undo]}],'deadline':'2000-01-01T00:00:00Z'}
    (path/'pending.json').write_text(json.dumps(journal))
    run(binary,'-restore-guards','-state-dir',temp)
    assert not marker.exists() and (path/'pending.json').exists(), 'Early guard mode performed journal undo'
    rules=run('nft','list','table','inet','natdeck_guard')
    assert '198.18.0.0/24' in rules and '198.19.0.0/24' in rules
    assert run('sysctl','-n','net.ipv4.ip_forward')=='0'
    run('nft','delete','table','inet','natdeck_guard')
    run(binary,'-restore','-state-dir',temp)
    assert marker.read_text()=='protected before undo'
    assert not (path/'pending.json').exists()
    assert json.loads((path/'config.json').read_text())['forwardingGuards']==old['forwardingGuards']
    rules=run('nft','list','table','inet','natdeck_guard')
    assert '198.18.0.0/24' in rules and '198.19.0.0/24' not in rules
    assert run('sysctl','-n','net.ipv4.ip_forward')=='0'
print('PASS: actual guard-only CLI restores pending/committed union without undo; startup repairs protection before recovery; final committed guard persists; forwarding stays off.')
PY
