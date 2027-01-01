#!/usr/bin/env python3
"""Install an independently pinned native Faultline binary to an isolated prefix."""
import argparse
import hashlib
import os
from pathlib import Path
import time
import tarfile
import zipfile
import subprocess
import tempfile
import urllib.parse
import urllib.request

from artifacts import Asset, VerificationError, host_target, manifest_assets, verify_archive, verify_binary, MAX_ARCHIVE

MARKER=b'faultline-managed-prefix-v1\n'


def version_check(path,version):
    result=subprocess.run([str(path),'version'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10,text=True)
    if result.returncode or result.stdout.strip()!=f'faultline {version}':raise VerificationError('executable version mismatch')


def install_bytes(data,asset,prefix):
    prefix=prefix.absolute()
    if prefix.is_symlink() or prefix.resolve()!=prefix:raise VerificationError('prefix must be a physical local path')
    if prefix.exists():
        if not prefix.is_dir():raise VerificationError('invalid prefix')
        marker=prefix/'.faultline-managed'
        if any(prefix.iterdir()) and (not marker.is_file() or marker.is_symlink() or marker.stat().st_size!=len(MARKER) or marker.read_bytes()!=MARKER):raise VerificationError('refusing non-managed prefix')
    # Version verification is done before changing the selected binary.
    with tempfile.TemporaryDirectory(prefix='faultline-verify-') as directory:
        test=Path(directory)/asset.executable;test.write_bytes(data);test.chmod(0o700);version_check(test,asset.release)
    prefix.mkdir(parents=True,exist_ok=True)
    marker=prefix/'.faultline-managed'
    if not marker.exists():marker.write_bytes(MARKER)
    bin_dir=prefix/'bin'
    if bin_dir.is_symlink():raise VerificationError('refusing linked bin directory')
    bin_dir.mkdir(exist_ok=True)
    destination=bin_dir/asset.executable
    if destination.is_symlink() or destination.exists() and not destination.is_file():raise VerificationError('refusing nonregular executable')
    fd,name=tempfile.mkstemp(prefix='.faultline-install-',dir=bin_dir);staged=Path(name)
    try:
        with os.fdopen(fd,'wb') as output:output.write(data);output.flush();os.fsync(output.fileno())
        staged.chmod(0o755)
        os.replace(staged,destination)
    finally:staged.unlink(missing_ok=True)
    return destination


class ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        url=urllib.parse.urlsplit(newurl)
        if url.scheme!='https' or url.username or url.password or url.hostname not in ('github.com','release-assets.githubusercontent.com','objects.githubusercontent.com') or url.port not in (None,443):raise VerificationError('unapproved release redirect')
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def fetch_archive(asset,directory):
    # Only an explicit, version-pinned, reviewed stable release can be fetched.
    if '-rc.' in asset.release:raise VerificationError('unpublished candidate requires local artifact')
    url=f'https://github.com/orivstelq/faultline/releases/download/v{asset.release}/{asset.name}'
    path=directory/asset.name
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),ReleaseRedirect())
    deadline=time.monotonic()+60
    with opener.open(url,timeout=15) as response,path.open('xb') as out:
        count=0
        while True:
            if time.monotonic()>deadline:raise VerificationError("archive download deadline")
            chunk=response.read(65536)
            if not chunk:break
            count+=len(chunk)
            if count>MAX_ARCHIVE:raise VerificationError('archive download limit exceeded')
            out.write(chunk)
    return path


def install(asset,prefix,archive=None,binary=None,download=False):
    if asset.target!=host_target():raise VerificationError('requested target is not native')
    if sum(x is not None and x is not False for x in (archive,binary,download))!=1:raise VerificationError('select exactly one archive, local binary or download')
    if binary is not None:data=verify_binary(binary,asset)
    elif archive is not None:data=verify_archive(archive,asset)
    else:
        with tempfile.TemporaryDirectory(prefix='faultline-download-') as directory:data=verify_archive(fetch_archive(asset,Path(directory)),asset)
    return install_bytes(data,asset,prefix)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--version');parser.add_argument('--platform',required=True);parser.add_argument('--sha256');parser.add_argument('--manifest',type=Path);parser.add_argument('--prefix',type=Path,required=True)
    source=parser.add_mutually_exclusive_group(required=True);source.add_argument('--archive',type=Path);source.add_argument('--binary',type=Path);source.add_argument('--download',action='store_true');args=parser.parse_args()
    try:
        if args.manifest:
            if args.version or args.sha256 or args.binary:raise VerificationError('manifest pins archives; use explicit pin for local binary')
            _,assets=manifest_assets(args.manifest);asset=assets.get(args.platform)
            if asset is None:raise VerificationError('target unavailable in manifest')
        else:asset=Asset(args.version,args.platform,args.sha256)
        installed=install(asset,args.prefix,args.archive,args.binary,args.download)
        print(f'Installed verified {asset.release} for {asset.target} in isolated prefix')
        assert installed.is_file()
    except (OSError,ValueError,VerificationError,subprocess.SubprocessError,tarfile.TarError,zipfile.BadZipFile) as exc:
        # Diagnostics are fixed for untrusted filesystem, URL and tool errors.
        raise SystemExit(str(exc) if isinstance(exc,VerificationError) else 'installation failed') from None


if __name__=='__main__':main()
