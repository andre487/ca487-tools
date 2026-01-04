#!/usr/bin/env python3
import argparse
import pathlib
import subprocess as sp

import cmn


def main():
    cmn.require_openssl()

    arg_parser = argparse.ArgumentParser()
    arg_parser.add_argument('path')
    args = arg_parser.parse_args()

    file_path = pathlib.Path(args.path).expanduser().absolute()
    if not file_path.is_file():
        raise FileNotFoundError(f'File not found: {file_path}')

    match file_path.suffix:
        case '.key':
            sp.check_call(['openssl', 'pkey', '-in', file_path, '-pubout', '-outform', 'PEM'])
        case '.csr':
            sp.check_call(['openssl', 'req', '-in', file_path, '-pubkey', '-outform', 'PEM', '-noout'])
        case '.crt':
            sp.check_call(['openssl', 'x509', '-in', file_path, '-pubkey', '-outform', 'PEM', '-noout'])
        case other:
            raise cmn.Ca487Error(f'Unknown extension: {other}')


if __name__ == '__main__':
    main()
