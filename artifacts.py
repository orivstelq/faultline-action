"""Verified Faultline archive handling shared by the installer and local Action."""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import tarfile
import zipfile

MAX_ARCHIVE = 64 * 1024 * 1024
MAX_EXPANDED = 96 * 1024 * 1024
TARGETS = ('darwin/amd64', 'darwin/arm64', 'linux/amd64', 'linux/arm64', 'windows/amd64')
VERSION = re.compile(r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-rc\.[1-9][0-9]*)?\Z')
DIGEST = re.compile(r'[0-9a-f]{64}\Z')


class VerificationError(Exception):
    pass


def host_target():
    system={'Darwin':'darwin','Linux':'linux','Windows':'windows'}.get(platform.system())
    arch={'arm64':'arm64','aarch64':'arm64','x86_64':'amd64','AMD64':'amd64'}.get(platform.machine())
    target=f'{system}/{arch}'
    if target not in TARGETS:raise VerificationError('unsupported native target')
    return target


def architecture(data):
    if data.startswith(b'\xcf\xfa\xed\xfe') and len(data)>=8:
        arch={0x1000007:'amd64',0x100000C:'arm64'}.get(int.from_bytes(data[4:8],'little'))
        if arch:return 'darwin',arch
    if data.startswith(b'\x7fELF\x02\x01') and len(data)>=20:
        arch={62:'amd64',183:'arm64'}.get(int.from_bytes(data[18:20],'little'))
        if arch:return 'linux',arch
    if data.startswith(b'MZ') and len(data)>=64:
        offset=int.from_bytes(data[60:64],'little')
        if data[offset:offset+6]==b'PE\0\0\x64\x86':return 'windows','amd64'
    raise VerificationError('unexpected executable architecture')


@dataclass(frozen=True)
class Asset:
    release: str
    target: str
    sha256: str
    size: int | None = None
    def __post_init__(self):
        if not isinstance(self.release,str) or not VERSION.fullmatch(self.release):raise VerificationError('invalid pinned version')
        if self.target not in TARGETS:raise VerificationError('unsupported target')
        if not isinstance(self.sha256,str) or not DIGEST.fullmatch(self.sha256):raise VerificationError('invalid trusted SHA-256')
        if self.size is not None and (type(self.size) is not int or not 1<=self.size<=MAX_ARCHIVE):raise VerificationError('invalid archive size')
    @property
    def base(self):return f'faultline_{self.release}_{self.target.replace("/","_")}'
    @property
    def name(self):return self.base+('.zip' if self.target.startswith('windows/') else '.tar.gz')
    @property
    def executable(self):return 'faultline.exe' if self.target.startswith('windows/') else 'faultline'


def duplicate_free(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise VerificationError('duplicate manifest key')
        result[key]=value
    return result


def manifest_assets(path):
    if path.stat().st_size>65536:raise VerificationError('manifest too large')
    data=json.loads(read_regular(path,65536),object_pairs_hook=duplicate_free)
    if not isinstance(data,dict) or set(data)!={'version','release','channel','assets'} or type(data['version']) is not int or data['version']!=1 or data['channel'] not in ('candidate','public') or not isinstance(data['assets'],list):raise VerificationError('unsupported manifest')
    expected=set(TARGETS if data['channel']=='candidate' else TARGETS[2:]);assets={}
    for item in data['assets']:
        if not isinstance(item,dict) or set(item)!={'target','filename','sha256','bytes','executable','distribution'}:raise VerificationError('invalid manifest asset')
        asset=Asset(data['release'],item['target'],item['sha256'],item['bytes'])
        if asset.target in assets or item['filename']!=asset.name or item['executable']!=asset.executable or item['distribution']!=('macos-local-only' if asset.target.startswith('darwin/') else 'release-intended'):raise VerificationError('inconsistent manifest asset')
        assets[asset.target]=asset
    if set(assets)!=expected:raise VerificationError('incomplete manifest target set')
    return data,assets


def read_regular(path,limit):
    before=path.stat()
    if not stat.S_ISREG(before.st_mode):raise VerificationError('input must be regular')
    flags=os.O_RDONLY|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_BINARY',0)
    descriptor=os.open(path,flags)
    with os.fdopen(descriptor,'rb') as stream:
        opened=os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before,opened):raise VerificationError('input changed during open')
        data=stream.read(limit+1)
    if not data or len(data)>limit:raise VerificationError('input size exceeded')
    return data


def checked_bytes(path,expected,limit=MAX_ARCHIVE):
    # Read and digest the same bounded bytes later parsed/executed. Never trust
    # a path name as proof of integrity or reopen an unchecked input.
    if not DIGEST.fullmatch(expected):raise VerificationError('invalid trusted SHA-256')
    data=read_regular(path,limit)
    if hashlib.sha256(data).hexdigest()!=expected:raise VerificationError('checksum mismatch')
    return data


def verify_binary(path,asset):
    data=checked_bytes(path,asset.sha256)
    if '/'.join(architecture(data))!=asset.target:raise VerificationError('binary architecture mismatch')
    return data


def verify_archive(path,asset,*,all_members=False):
    import io
    if path.name!=asset.name:raise VerificationError('archive filename mismatch')
    data=checked_bytes(path,asset.sha256)
    if asset.size is not None and len(data)!=asset.size:raise VerificationError('archive size mismatch')
    files={}; seen=set(); total=0
    def accept(name,size,mode,read):
        nonlocal total
        parts=PurePosixPath(name).parts
        if (len(parts)<2 or parts[0]!=asset.base or any(part in ('','.','..') for part in name.split('/')) or '\\' in name or ':' in name or name in seen or len(seen)>=256 or not 0<=size<=MAX_EXPANDED-total):raise VerificationError('invalid archive member')
        seen.add(name);total+=size
        relative='/'.join(parts[1:])
        if all_members or relative==asset.executable:
            payload=read()
            if len(payload)!=size:raise VerificationError('member length mismatch')
            files[relative]=(payload,mode&0o777)
    if asset.name.endswith('.zip'):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for entry in archive.infolist():
                mode=entry.external_attr>>16
                if not stat.S_ISREG(mode):raise VerificationError('nonregular archive member')
                accept(entry.filename,entry.file_size,mode,lambda:archive.read(entry))
    else:
        with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as archive:
            for entry in archive:
                if not entry.isfile():raise VerificationError('nonregular archive member')
                accept(entry.name,entry.size,entry.mode,lambda:archive.extractfile(entry).read())
    if asset.executable not in files or files[asset.executable][1]!=0o755 or '/'.join(architecture(files[asset.executable][0]))!=asset.target:raise VerificationError('invalid or missing executable')
    return files if all_members else files[asset.executable][0]
