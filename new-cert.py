#!/usr/bin/env python3
import cmn


def main():
    cmn.require_openssl()

    logger = cmn.get_logger()
    cmn.bind_readline()

    ca_dir = cmn.get_ca_dir()

    with cmn.completer_ctx(cmn.service_name_completer):
        service_name = input('Service name: ').strip()
    cmn.validate_service_name(service_name)

    service_dir = ca_dir / service_name
    create_service_dir = False
    if service_dir.exists():
        if not cmn.confirm_yn('Service dir already exists. Continue?'):
            logger.info('Do nothing')
            return
        logger.info('Handling service %s', service_name)
    else:
        logger.info('Creating service %s', service_name)
        create_service_dir = True

    if service_dir.exists() and not service_dir.is_dir():
        raise cmn.Ca487Error(f'Path exists, but not a dir: {service_dir}')

    key_file = service_dir / f'{service_name}.key'
    crt_file = service_dir / f'{service_name}.crt'
    csr_file = service_dir / f'{service_name}.csr'
    if crt_file.exists() and not cmn.confirm_yn('Certificate file already exists. Continue?'):
        logger.info('Do nothing')
        return

    generate_new_key = False
    if key_file.exists() and cmn.confirm_yn('Key file already exists. Use it?', default=True):
        logger.info('Using existing service key')
    else:
        generate_new_key = True

    cmn.set_completer(cmn.history_completer)

    cert_params = cmn.get_cert_common_params()
    cert_params.country = cmn.confirm('Country', cert_params.country)
    cert_params.state = cmn.confirm('State', cert_params.state)
    cert_params.locality = cmn.confirm('Locality', cert_params.locality)
    cert_params.organization = cmn.confirm('Organization', cert_params.organization)
    cert_params.days = cmn.confirm('Days', cert_params.days)

    if not cert_params.days.isnumeric():
        raise cmn.Ca487Error(f'Days parameter must be numeric')

    while True:
        name = input('DNS name (empty for break): ').strip()
        if name == '':
            break
        try:
            cmn.validate_dns_name(name)
            cert_params.dns_names.append(name)
        except cmn.Ca487Error as e:
            logger.error(e)

    while True:
        ip_addr = input('IP address (empty for break): ').strip()
        if ip_addr == '':
            break
        try:
            cert_params.ip_addrs.append(cmn.canonize_ip_addr(ip_addr))
        except cmn.Ca487Error as e:
            logger.error(e)

    if not cert_params.dns_names and not cert_params.ip_addrs:
        raise cmn.Ca487Error(f'No DNS names or IP addresses provided')

    if create_service_dir:
        logger.info('Creating service directory: %s', service_dir.name)
        service_dir.mkdir(parents=True, exist_ok=True)

    if generate_new_key:
        cmn.generate_service_key(key_file)

    cmn.generate_cert_request(key_file, csr_file, cert_params)
    cmn.issue_new_cert(
        cmn.get_root_key(),
        cmn.get_root_cert(),
        cert_params.days,
        csr_file,
        crt_file,
    )


if __name__ == '__main__':
    main()
