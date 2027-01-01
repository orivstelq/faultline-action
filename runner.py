#!/usr/bin/env python3
"""Runner-host Action entrypoint. Preserve the absolute CLI gate exit status."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import tarfile
import zipfile
import time

from artifacts import Asset, VerificationError, host_target
from install import install

MAX_DECISION=32*1024*1024
MAX_SUMMARY=64*1024
MAX_EXPORT=2*1024*1024
STATUS={0:'PASS',1:'ERROR',3:'FAIL',4:'INCONCLUSIVE',130:'CANCELED'}


def artifact_directory(workspace,name):
    if not name or len(name)>160 or '\n' in name or '\r' in name or '\\' in name:raise VerificationError('invalid artifact directory')
    relative=Path(name)
    if relative.is_absolute() or any(p in ('..','.') for p in relative.parts):raise VerificationError('invalid artifact directory')
    target=workspace/relative
    if target.resolve()!=target or target.exists():raise VerificationError('artifact directory must be fresh and local')
    target.mkdir(parents=True)
    return target


def bounded_command(arguments,limit,timeout):
    # File capture in an owned temporary directory avoids unbounded heap use.
    # Polling caps output and forwards cancellation to the owned child only.
    with tempfile.TemporaryFile() as output,tempfile.TemporaryFile() as errors:
        process=subprocess.Popen(arguments,stdout=output,stderr=errors)
        deadline=time.monotonic()+timeout;interrupted=False;overflow=False;timed_out=False
        try:
            while process.poll() is None:
                if time.monotonic()>deadline or os.fstat(output.fileno()).st_size>limit or os.fstat(errors.fileno()).st_size>65536:
                    timed_out=time.monotonic()>deadline
                    overflow=os.fstat(output.fileno()).st_size>limit or os.fstat(errors.fileno()).st_size>65536
                    process.terminate()
                    try:process.wait(timeout=3)
                    except subprocess.TimeoutExpired:process.kill();process.wait()
                    break
                time.sleep(0.025)
        except KeyboardInterrupt:
            interrupted=True
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
                try:process.wait(timeout=4)
                except subprocess.TimeoutExpired:process.kill();process.wait()
        output.seek(0);data=output.read(limit+1)
        if timed_out or overflow or len(data)>limit:return 1,b''
        if interrupted:return 130,data
        return process.returncode if process.returncode>=0 else 1,data


def setup_failure(artifacts,reason,code=1):
    status="CANCELED" if code==130 else "ERROR"
    if artifacts:
        (artifacts/'runner-status.json').write_text(json.dumps({'status':status,'exit_code':code,'reason':reason})+'\n')
        (artifacts/'summary.md').write_text(f'## Faultline required gate: {status}\n\n`{reason}`. No validated gate decision is available.\n')
    return status,code,code


def validate_and_export(binary,raw,gate_status,artifacts):
    # Only store output after the same strict CLI decision importer validates
    # it and its absolute status agrees with the actual gate process result.
    verified,canonical=bounded_command([binary,'gate-report',str(raw),'--format','json'],MAX_DECISION,20)
    if verified!=gate_status or gate_status not in STATUS:return setup_failure(artifacts,'decision_validation_failed',gate_status if gate_status in (3,4,130) else 1)
    try:decision=json.loads(canonical)
    except (ValueError,TypeError):return setup_failure(artifacts,'decision_validation_failed',gate_status if gate_status in (3,4,130) else 1)
    if not isinstance(decision,dict) or decision.get('status')!=STATUS[gate_status] or decision.get('exit_code')!=gate_status:return setup_failure(artifacts,'decision_status_mismatch',gate_status if gate_status in (3,4,130) else 1)
    (artifacts/'decision.json').write_bytes(canonical)
    # The CLI exporter uses only validated public IDs and fixed reason codes.
    export_status=0
    for fmt,name,limit in [('markdown','summary.md',MAX_SUMMARY),('junit','junit.xml',MAX_EXPORT)]:
        code,data=bounded_command([binary,'gate-report',str(raw),'--format',fmt],limit,20)
        if code!=gate_status or not data:export_status=1
        else:(artifacts/name).write_bytes(data)
    if not (artifacts/'summary.md').exists():
        (artifacts/'summary.md').write_text(f'## Faultline required gate: {STATUS[gate_status]}\n\nSee validated decision.json; summary unavailable or exceeded its bound.\n')
    if export_status:(artifacts/'runner-status.json').write_text(json.dumps({'reason':'export_unavailable','gate_exit_code':gate_status})+'\n')
    return STATUS[gate_status],gate_status,gate_status or export_status


def main():
    artifacts=None;name='faultline-artifacts';status='ERROR';gate_code=1;code=1
    try:
        workspace=Path(os.environ.get('GITHUB_WORKSPACE',os.getcwd())).resolve()
        name=os.environ.get('FAULTLINE_ARTIFACT_DIR','faultline-artifacts')
        artifacts=artifact_directory(workspace,name)
        version=os.environ.get('FAULTLINE_VERSION','');digest=os.environ.get('FAULTLINE_SHA256','');target=os.environ.get('FAULTLINE_PLATFORM','') or host_target()
        asset=Asset(version,target,digest)
        policy=os.environ.get('FAULTLINE_POLICY','')
        if not policy or not Path(policy).is_file():raise VerificationError('reviewed policy unavailable')
        policy=str(Path(policy).resolve())
        local=os.environ.get('FAULTLINE_LOCAL_BINARY','');archive=os.environ.get('FAULTLINE_ARCHIVE','')
        if local and archive:raise VerificationError('choose one candidate source')
        with tempfile.TemporaryDirectory(prefix='faultline-action-',dir=os.environ.get('RUNNER_TEMP') or None) as work:
            base=Path(work).resolve();binary=install(asset,base/'prefix',archive=Path(archive) if archive else None,binary=Path(local) if local else None,download=not(local or archive))
            raw=base/'decision.json';gate_code,data=bounded_command([str(binary),'gate',policy],MAX_DECISION,120)
            if not data:status,gate_code,code=setup_failure(artifacts,'gate_decision_unavailable',gate_code if gate_code in (3,4,130) else 1)
            else:
                raw.write_bytes(data)
                status,gate_code,code=validate_and_export(str(binary),raw,gate_code,artifacts)
    except KeyboardInterrupt:status,gate_code,code=setup_failure(artifacts,'action_canceled',130)
    except (OSError,ValueError,VerificationError,subprocess.SubprocessError,tarfile.TarError,zipfile.BadZipFile):status,gate_code,code=setup_failure(artifacts,'setup_or_integrity_failed')
    try:
        if output:=os.environ.get('GITHUB_OUTPUT'):
            with Path(output).open('a') as f:
                f.write(f'status={status}\nexit-code={gate_code}\nwrapper-exit-code={code}\n')
                if artifacts:f.write(f'artifact-path={name}\n')
        if summary:=os.environ.get('GITHUB_STEP_SUMMARY'):
            with Path(summary).open('a') as f:
                if artifacts and (artifacts/'summary.md').is_file():f.write((artifacts/'summary.md').read_text()[:MAX_SUMMARY])
                else:f.write('## Faultline required gate unavailable\n')
    except OSError:code=code or 1
    print(f'Faultline required gate {status} (exit {code})')
    return code


if __name__=='__main__':
    # CI commonly signals TERM. Convert it to a cancellation of the current
    # bounded child; never send signals outside the owned process.
    signal.signal(signal.SIGTERM,lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    sys.exit(main())
