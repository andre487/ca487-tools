import dataclasses
import functools
import ipaddress
import json
import logging
import os
import pathlib
import re
import readline
import shutil
import subprocess as sp
import sys


class Ca487Error(Exception):
    pass


def get_logger():
    logger = logging.getLogger('l')
    logger.handlers.clear()
    logger.propagate = False
    logger.setLevel(logging.INFO)

    handler = logging.StreamHandler(sys.stderr)
    fmt = logging.Formatter('%(asctime)s %(levelname)s\t%(message)s')
    handler.setFormatter(fmt)
    logger.addHandler(handler)

    return logger


logger = get_logger()


@dataclasses.dataclass
class CertParams:
    country: str = dataclasses.field(default='')
    state: str = dataclasses.field(default='')
    locality: str = dataclasses.field(default='')
    organization: str = dataclasses.field(default='')
    days: str = dataclasses.field(default='365')
    dns_names: list[str] = dataclasses.field(default_factory=list)
    ip_addrs: list[str] = dataclasses.field(default_factory=list)


@functools.lru_cache
def get_ca_dir():
    path = pathlib.Path(os.getenv('CA487_PATH', '~/ca487')).expanduser().absolute()
    if not path.is_dir():
        raise FileNotFoundError('CA487 not found')
    return path


@functools.lru_cache
def get_cert_common_params():
    params_file = get_ca_dir() / 'params.json'
    if not params_file.exists():
        return CertParams()

    data = json.loads(params_file.read_text())
    return CertParams(**data)


def get_root_key():
    return get_ca_dir() / 'root_ca.key'


def get_root_cert():
    return get_ca_dir() / 'root_ca.crt'


def get_service_dirs():
    return sorted(x for x in get_ca_dir().iterdir() if x.is_dir())


def get_service_names():
    return [x.name for x in get_service_dirs()]


def require_openssl():
    if not shutil.which('openssl'):
        raise FileNotFoundError('openssl not found')


def bind_readline():
    readline.parse_and_bind('tab: complete')
    readline.parse_and_bind('bind ^I rl_complete')

    readline.set_history_length(1000)
    readline.write_history_file(os.path.join(os.path.dirname(os.path.realpath(__file__)), '.history'))


def set_completer(func):
    readline.set_completer(func)


def set_empty_completer():
    readline.set_completer(empty_completer)


def empty_completer(_text, _state):
    return None


def service_name_completer(text, state):
    service_names = get_service_names()
    if text == '':
        try:
            return service_names[state]
        except IndexError:
            return None

    matched_services = [x for x in service_names if x.startswith(text)]
    try:
        return matched_services[state]
    except IndexError:
        return None


def confirm(message, default=''):
    set_empty_completer()
    res = input(message + f' [{default}]: ').strip()
    if res == '':
        return default
    return res


def confirm_yn(message, default=False):
    set_empty_completer()
    suffix = ' [y/N]: '
    if default:
        suffix = ' [Y/n]: '

    ans = input(message + suffix).strip().lower()
    if ans == '' and default:
        ans = 'y'
    return ans == 'y'


def validate_service_name(service_name):
    if not re.match(r'^[a-zA-Z0-9_-]+$', service_name):
        raise Ca487Error('Invalid service name')


def validate_dns_name(dns_name):
    if not re.match(r'^[a-z0-9][a-z0-9_.-]+[a-z0-9]$', dns_name):
        raise Ca487Error('Invalid DNS name')


def canonize_ip_addr(ip_addr_str):
    try:
        return str(ipaddress.IPv4Address(ip_addr_str))
    except ValueError:
        pass

    try:
        return str(ipaddress.IPv6Address(ip_addr_str))
    except ValueError:
        pass

    raise Ca487Error('Invalid IP address')


def generate_service_key(key_path):
    logger.info('Generating new service key')
    sp.check_call(['openssl', 'ecparam', '-genkey', '-name', 'prime256v1', '-noout', '-out', key_path])


def generate_cert_request(key_file, csr_file, cp: CertParams):
    logger.info('Generating new certificate request')

    if cp.dns_names:
        canonical_name = cp.dns_names[0]
        cp.dns_names.pop(0)
    elif cp.ip_addrs:
        canonical_name = cp.ip_addrs[0]
        cp.ip_addrs.pop(0)
    else:
        raise Ca487Error('No DNS names or IP addresses specified')

    call_params = [
        'openssl', 'req', '-new',
        '-key', key_file, '-sha256',
        '-subj', f'/C={cp.country}/ST={cp.state}/L={cp.locality}/O={cp.organization}/CN={canonical_name}',
    ]

    if cp.dns_names or cp.ip_addrs:
        add_ext_parts = []
        for name in cp.dns_names:
            add_ext_parts.append(f'DNS:{name}')
        for addr in cp.ip_addrs:
            add_ext_parts.append(f'IP:{addr}')
        call_params.extend(['-addext', 'subjectAltName=' + ','.join(add_ext_parts)])

    sp.check_call([*call_params, '-out', csr_file])


def issue_new_cert(ca_key_file, ca_cert_file, days, csr_file, crt_file):
    logger.info('Issuing new certificate')
    sp.check_call([
        'openssl', 'x509', '-req',
        '-in', csr_file, '-CA', ca_cert_file, '-CAkey', ca_key_file,
        '-CAcreateserial',
        '-sha256', '-days', days,
        '-out', crt_file,
    ])
