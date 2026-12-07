import os
import shutil

from certauth.certauth import main, CertificateAuthority, FileCache, LRUCache, ROOT_CA

import tempfile
from OpenSSL import crypto
from OpenSSL.SSL import FILETYPE_PEM
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12
import datetime
import time

import pytest


CA_ROOT_FILENAME = 'certauth_test_ca.pem'


@pytest.fixture
def ca():
    return CertificateAuthority('Test CA', TEST_CA_ROOT, TEST_CA_DIR)


def setup_module():
    global TEST_CA_DIR
    TEST_CA_DIR = tempfile.mkdtemp()

    global orig_cwd
    orig_cwd = os.getcwd()
    os.chdir(TEST_CA_DIR)

    global TEST_CA_ROOT
    TEST_CA_ROOT = os.path.join(TEST_CA_DIR, CA_ROOT_FILENAME)

def teardown_module():
    os.chdir(orig_cwd)

    shutil.rmtree(TEST_CA_DIR)
    assert not os.path.isdir(TEST_CA_DIR)
    assert not os.path.isfile(TEST_CA_ROOT)


def verify_cert_san(cert, san_list):
    san = cert.to_cryptography().extensions.get_extension_for_class(x509.SubjectAlternativeName)
    sans = [('DNS:' if isinstance(n, x509.DNSName) else 'IP Address:') + str(n.value)
            for n in san.value]


    print('{} vs {}'.format(set(sans), set(san_list)))

    assert set(sans) == set(san_list)

    #assert str(cert.get_extension(0)) == san_string

    #if 'IP Address' in san_string:
    #    print(crypto.dump_certificate(crypto.FILETYPE_TEXT, cert).decode('utf-8'))
    #    assert False

def verify_san(ca, filename, san_list):
    assert os.path.isfile(filename)
    with open(filename, 'rb') as fh:
        cert, key = ca.read_pem(fh)

    verify_cert_san(cert, san_list)


def test_create_root():
    ret = main([TEST_CA_ROOT, '-c', 'Test Root Cert'])
    assert ret == 0

def test_file_create_host_cert(ca):
    ret = main([TEST_CA_ROOT, '-d', TEST_CA_DIR, '-n', 'example.com'])
    assert ret == 0
    certfile = os.path.join(TEST_CA_DIR, 'example.com.pem')

    verify_san(ca, certfile, ['DNS:example.com'])

def test_file_create_wildcard_host_cert_force_overwrite(ca):
    ret = main([TEST_CA_ROOT, '-d', TEST_CA_DIR, '--hostname', 'example.com', '-w', '-f'])
    assert ret == 0
    certfile = os.path.join(TEST_CA_DIR, 'example.com.pem')

    verify_san(ca, certfile, ['DNS:example.com', 'DNS:*.example.com'])

def test_file_wildcard(ca):
    cert_filename = ca.get_wildcard_cert('test.example.proxy')
    filename = os.path.join(TEST_CA_DIR, 'example.proxy.pem')
    assert cert_filename == filename

    verify_san(ca, filename, ['DNS:example.proxy', 'DNS:*.example.proxy'])

    os.remove(filename)

def test_file_wildcard_no_subdomain(ca):
    cert_filename = ca.get_wildcard_cert('example.proxy')
    filename = os.path.join(TEST_CA_DIR, 'example.proxy.pem')
    assert cert_filename == filename

    verify_san(ca, filename, ['DNS:example.proxy', 'DNS:*.example.proxy'])

    os.remove(filename)

def test_file_wildcard_subdomains(ca):
    cert_filename = ca.get_wildcard_cert('a.b.c.test.example.com')
    filename = os.path.join(TEST_CA_DIR, 'b.c.test.example.com.pem')
    assert cert_filename == filename

    verify_san(ca, filename, ['DNS:b.c.test.example.com', 'DNS:*.b.c.test.example.com'])

    os.remove(filename)

def test_file_non_wildcard(ca):
    cert_filename = ca.cert_for_host('test2.example.proxy')
    filename = os.path.join(TEST_CA_DIR, 'test2.example.proxy.pem')
    assert cert_filename == filename

    verify_san(ca, filename, ['DNS:test2.example.proxy'])

    os.remove(filename)

def test_file_ip_non_wildcard(ca):
    cert_filename = ca.cert_for_host('192.168.0.2')
    filename = os.path.join(TEST_CA_DIR, '192.168.0.2.pem')
    assert cert_filename == filename

    verify_san(ca, filename, ['IP Address:192.168.0.2', 'DNS:192.168.0.2'])

    os.remove(filename)

def test_file_ips(ca):
    wanted_ips = ['192.168.1.1', '10.1.1.1', '2001:0:0:0:0:0:0:1002']
    cert_filename = ca.cert_for_host('myhost', cert_ips=wanted_ips)

    verify_san(ca, cert_filename, ['IP Address:192.168.1.1', 'IP Address:10.1.1.1', 'IP Address:2001::1002', 'DNS:myhost'])

    os.remove(cert_filename)

def test_file_fqdns(ca):
    wanted_fqdns = ['example.com', 'example.net', 'example.org']
    cert_filename = ca.cert_for_host('myhost', cert_fqdns=wanted_fqdns)

    verify_san(ca, cert_filename, ['DNS:example.com', 'DNS:example.net', 'DNS:example.org', 'DNS:myhost'])

    os.remove(cert_filename)

def test_file_ips_and_fqdns(ca):
    wanted_fqdns = ['example.com', 'example.net', 'example.org']
    wanted_ips = ['10.1.1.1', '2001:0:0:0:0:0:0:1002']
    cert_filename = ca.cert_for_host('myhost', cert_fqdns=wanted_fqdns, cert_ips=wanted_ips)

    verify_san(ca, cert_filename, ['DNS:example.com', 'DNS:example.net', 'DNS:example.org',
                                   'IP Address:10.1.1.1', 'IP Address:2001::1002',
                                   'DNS:myhost'])

    os.remove(cert_filename)

def test_file_ipv6_wildcard_ignore(ca):
    cert_filename = ca.get_wildcard_cert('2001:0db8:85a3:0000:0000:8a2e:0370:7334')
    filename = os.path.join(TEST_CA_DIR, '2001-0db8-85a3-0000-0000-8a2e-0370-7334.pem')
    assert cert_filename == filename

    verify_san(ca, filename, ['IP Address:2001:db8:85a3::8a2e:370:7334', 'DNS:2001:0db8:85a3:0000:0000:8a2e:0370:7334'])

    os.remove(filename)

def test_file_create_already_exists(ca):
    ret = main([TEST_CA_ROOT, '-d', TEST_CA_DIR, '-n', 'example.com', '-w'])
    assert ret == 1
    certfile = os.path.join(TEST_CA_DIR, 'example.com.pem')

    # from previous run
    verify_san(ca, certfile, ['DNS:example.com', 'DNS:*.example.com'])

    # remove now
    os.remove(certfile)

def test_in_mem_cert():
    cert_cache = {}
    ca = CertificateAuthority('Test CA', TEST_CA_ROOT, cert_cache, overwrite=True)
    res = ca.load_cert('test.example.proxy')
    assert 'test.example.proxy' in cert_cache, cert_cache.keys()

    cached_value = cert_cache['test.example.proxy']
    cert, key = ca.load_cert('test.example.proxy')

    verify_cert_san(cert, ['DNS:test.example.proxy'])

    # assert underlying cache unchanged
    assert cached_value == cert_cache['test.example.proxy']

def test_in_mem_parent_wildcard_cert():
    cert_cache = {}
    ca = CertificateAuthority('Test CA', TEST_CA_ROOT, cert_cache)
    cert, key = ca.load_cert('test.example.proxy', wildcard=True, wildcard_use_parent=True)
    assert 'example.proxy' in cert_cache, cert_cache.keys()

    cached_value = cert_cache['example.proxy']
    cert2, key2 = ca.load_cert('example.proxy')
    # assert underlying cache unchanged
    assert cached_value == cert_cache['example.proxy']

    verify_cert_san(cert2, ['DNS:example.proxy', 'DNS:*.example.proxy'])

def test_in_mem_parent_wildcard_cert_at_tld():
    cert_cache = {}
    ca = CertificateAuthority('Test CA', TEST_CA_ROOT, cert_cache)
    cert, key = ca.load_cert('example.org.uk', wildcard=True, wildcard_use_parent=True)
    assert 'example.org.uk' in cert_cache, cert_cache.keys()

    cached_value = cert_cache['example.org.uk']
    cert2, key2 = ca.load_cert('example.org.uk')
    # assert underlying cache unchanged
    assert cached_value == cert_cache['example.org.uk']

    verify_cert_san(cert2, ['DNS:example.org.uk', 'DNS:*.example.org.uk'])

def test_in_mem_parent_wildcard_cert_2():
    cert_cache = {}
    ca = CertificateAuthority('Test CA', TEST_CA_ROOT, cert_cache)
    cert, key = ca.load_cert('test.example.org.uk', wildcard=True, wildcard_use_parent=True)
    assert 'example.org.uk' in cert_cache, cert_cache.keys()

    cached_value = cert_cache['example.org.uk']
    cert2, key2 = ca.load_cert('example.org.uk')
    # assert underlying cache unchanged
    assert cached_value == cert_cache['example.org.uk']

    verify_cert_san(cert2, ['DNS:example.org.uk', 'DNS:*.example.org.uk'])

def test_create_root_already_exists():
    ret = main([TEST_CA_ROOT])
    # not created, already exists
    assert ret == 1
    # remove now
    os.remove(TEST_CA_ROOT)

def test_create_root_subdir():
    # create a new cert in a subdirectory
    subdir = os.path.join(TEST_CA_DIR, 'subdir')

    ca_file = os.path.join(subdir, 'certauth_test_ca.pem')

    certs_dir = os.path.join(subdir, 'certs')

    ca = CertificateAuthority('Test CA', ca_file, certs_dir)

    assert os.path.isdir(subdir)
    assert os.path.isfile(ca_file)
    assert os.path.isdir(certs_dir)

    assert ca.get_root_pem_filename() == ca_file

def test_custom_not_before_not_after():
    ca = CertificateAuthority('Test Custom CA', TEST_CA_ROOT,
                              cert_not_before=-60 * 60,
                              cert_not_after=60 * 60 * 24 * 3)

    # check PKCS12
    buff_pk12 = ca.get_root_PKCS12()
    assert len(buff_pk12) > 0

    cert = crypto.X509.from_cryptography(pkcs12.load_pkcs12(buff_pk12, None).cert.certificate)

    expected_not_before = datetime.datetime.utcnow() - datetime.timedelta(seconds=60 * 60)
    expected_not_after = datetime.datetime.utcnow() + datetime.timedelta(seconds=60 * 60 * 24 * 3)


    actual_not_before = datetime.datetime.strptime(
            cert.get_notBefore().decode('ascii'), '%Y%m%d%H%M%SZ')
    actual_not_after = datetime.datetime.strptime(
            cert.get_notAfter().decode('ascii'), '%Y%m%d%H%M%SZ')

    time.mktime(expected_not_before.utctimetuple())
    assert abs((time.mktime(actual_not_before.utctimetuple()) - time.mktime(expected_not_before.utctimetuple()))) < 10
    assert abs((time.mktime(actual_not_after.utctimetuple()) - time.mktime(expected_not_after.utctimetuple()))) < 10


def test_ca_cert_in_mem():
    root_cert_dict = {}

    ca = CertificateAuthority('Test CA', root_cert_dict, 10)

    # check PEM
    buff_pem = ca.get_root_pem()
    assert len(buff_pem) > 0

    # PEM stored in root_cert_dict
    assert root_cert_dict[ROOT_CA] == buff_pem

    cert_pem = crypto.load_certificate(FILETYPE_PEM, buff_pem)

    # check PKCS12
    buff_pk12 = ca.get_root_PKCS12()
    assert len(buff_pk12) > 0

    cert_pk12 = pkcs12.load_pkcs12(buff_pk12, None).cert.certificate


def test_host_cert_authority_key_id():
    ca = CertificateAuthority('Test CA', {}, 10)
    cert, key = ca.load_cert('example.com')

    ski = ca.ca_cert.to_cryptography().extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    aki = cert.to_cryptography().extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)

    assert not aki.critical
    assert aki.value.key_identifier == ski.value.digest


def test_ca_lru_cache():
    lru = LRUCache(max_size=2)
    ca = CertificateAuthority('Test CA LRU Cache', TEST_CA_ROOT, lru)

    res = ca.load_cert('example.com')
    assert 'example.com' in lru
    assert len(lru) == 1

    res = ca.load_cert('ABC.example.com')
    assert 'ABC.example.com' in lru
    assert 'example.com' in lru
    assert len(lru) == 2

    res = ca.load_cert('XYZ.example.com', include_cache_key=True)
    assert res[2] == 'XYZ.example.com'

    assert 'XYZ.example.com' in lru
    assert 'ABC.example.com' in lru
    assert len(lru) == 2

    assert 'example.com' not in lru


def test_create_root_no_dir_already_exists():
    ret = main([CA_ROOT_FILENAME, '-c', 'Test Root Cert'])
    assert ret == 1

