# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import json
import os
from datetime import datetime, timezone

from ansible_collections.community.internal_test_tools.tests.unit.compat.mock import patch
from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_cert_info

from .pfsense_module import TestPFSenseModule

# Test certificates and CRL made for these tests only (EC keys thrown away), stored as pfSense stores them:
# the base64 of the PEM text.
ROOT_CA_CRT = (
    "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUJmRENDQVNLZ0F3SUJBZ0lCQVRBS0JnZ3Foa2pPUFFRREFqQTlNUXN3Q1FZRFZRUUdFd0pWVXpFVU1CSUcKQTFVRUNnd0xSWGhoYlhCc1pTQl"
    "BjbWN4R0RBV0JnTlZCQU1NRDBWNFlXMXdiR1VnVW05dmRDQkRRVEFlRncweQpOakF4TURFd01EQXdNREJhRncwek5qQXhNREV3TURBd01EQmFNRDB4Q3pBSkJnTlZCQVlUQWxWVE1SUXdFZ1lEClZR"
    "UUtEQXRGZUdGdGNHeGxJRTl5WnpFWU1CWUdBMVVFQXd3UFJYaGhiWEJzWlNCU2IyOTBJRU5CTUZrd0V3WUgKS29aSXpqMENBUVlJS29aSXpqMERBUWNEUWdBRTlGUEF0ejd0UWtJS2JtaGExMG5sTX"
    "V6azFPT0VIb2J1eDlsUQpXUnp1YTZHOUh2bVE0RXowZ1NJVFZsdGZjNzZXNVdFWGtNcFVkZWVCSXZzdDR2TVZKcU1UTUJFd0R3WURWUjBUCkFRSC9CQVV3QXdFQi96QUtCZ2dxaGtqT1BRUURBZ05J"
    "QURCRkFpRUE2ZEgvVjIyTGJsZjRyNFMzd2xwWVMwU3AKdW1qQ0RPU1hkWWMwZ2JNTFR6Z0NJQ003UUw3clJnU1hFbTlUY1prVDcwY2JzbXNQMWMzYll4RzFQbkE4V1BmYgotLS0tLUVORCBDRVJUSU"
    "ZJQ0FURS0tLS0tCg=="
)
INTER_CA_CRT = (
    "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUJoRENDQVNxZ0F3SUJBZ0lCQWpBS0JnZ3Foa2pPUFFRREFqQTlNUXN3Q1FZRFZRUUdFd0pWVXpFVU1CSUcKQTFVRUNnd0xSWGhoYlhCc1pTQl"
    "BjbWN4R0RBV0JnTlZCQU1NRDBWNFlXMXdiR1VnVW05dmRDQkRRVEFlRncweQpOakF5TURFd01EQXdNREJhRncwek1UQXlNREV3TURBd01EQmFNRVV4Q3pBSkJnTlZCQVlUQWxWVE1SUXdFZ1lEClZR"
    "UUtEQXRGZUdGdGNHeGxJRTl5WnpFZ01CNEdBMVVFQXd3WFJYaGhiWEJzWlNCSmJuUmxjbTFsWkdsaGRHVWcKUTBFd1dUQVRCZ2NxaGtqT1BRSUJCZ2dxaGtqT1BRTUJCd05DQUFTdXgraVBlNFcxbW"
    "dlS25XRElWOWx6Ym15MwprZDdEVXhXeXl3cnpSc29IbEhrV1o1cURxRm1jZ0N1ZFhIN3FtR083L0hXcDdFTHlvQklzdHVtc0FMc0dveE13CkVUQVBCZ05WSFJNQkFmOEVCVEFEQVFIL01Bb0dDQ3FH"
    "U000OUJBTUNBMGdBTUVVQ0lRQ05DZ2xmQWRndDhMa2kKRS9SSG5CT1d4b2h6TW9temFZV3BtWGlpRXZKUVdRSWdMUEZkMWNZalNxOGs0TTIrUFE4NkVMSFNsYk9lb0poYQpsRkEzejZrMVNiWT0KLS"
    "0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQo="
)
SERVER_CRT = (
    "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUNtRENDQWorZ0F3SUJBZ0lDRWpRd0NnWUlLb1pJemowRUF3SXdSVEVMTUFrR0ExVUVCaE1DVlZNeEZEQVMKQmdOVkJBb01DMFY0WVcxd2JHVW"
    "dUM0puTVNBd0hnWURWUVFEREJkRmVHRnRjR3hsSUVsdWRHVnliV1ZrYVdGMApaU0JEUVRBZUZ3MHlOakE1TVRBd01EQXdNREJhRncweU56QXpNamt3TURBd01EQmFNSUd5TVFzd0NRWURWUVFHCkV3"
    "SlZVekVXTUJRR0ExVUVDQXdOUlhoaGJYQnNaU0JUZEdGMFpURVZNQk1HQTFVRUJ3d01SWGhoYlhCc1pTQkQKYVhSNU1SUXdFZ1lEVlFRS0RBdEZlR0Z0Y0d4bElFOXlaekVRTUE0R0ExVUVDd3dIVG"
    "1WMGQyOXlhekVSTUE4RwpBMVVFQ3d3SVUyVmpkWEpwZEhreEZ6QVZCZ05WQkFNTURtWjNMbVY0WVcxd2JHVXVZMjl0TVNBd0hnWUpLb1pJCmh2Y05BUWtCRmhGaFpHMXBia0JsZUdGdGNHeGxMbU52"
    "YlRCWk1CTUdCeXFHU000OUFnRUdDQ3FHU000OUF3RUgKQTBJQUJDYzdmSDNpb0MxM0VScjFEMmoxT1hLNXJsUFlQZjZneGpBVDJERjRIRjJNN3BVY29aVUMrWEdhMFIwLwpvRFl0Rk5Sa3h4WUFGUW"
    "NnSWFNOTUwQlcyQ2VqZ2JBd2dhMHdEQVlEVlIwVEFRSC9CQUl3QURDQm5BWURWUjBSCkJJR1VNSUdSZ2c1bWR5NWxlR0Z0Y0d4bExtTnZiWUlQZG5CdUxtVjRZVzF3YkdVdVkyOXRod1RBQUFJQmh4"
    "QWcKQVEyNEFBQUFBQUFBQUFBQUFBQUJnUkZoWkcxcGJrQmxlR0Z0Y0d4bExtTnZiWVlYYUhSMGNITTZMeTltZHk1bAplR0Z0Y0d4bExtTnZiUytrSlRBak1Rc3dDUVlEVlFRR0V3SlZVekVVTUJJR0"
    "ExVUVDZ3dMUlhoaGJYQnNaU0JQCmNtZUlBeW9EQkRBS0JnZ3Foa2pPUFFRREFnTkhBREJFQWlBN1Jtb1pEZXJiRTM4SFgzdjlOSUxiMVpadkdTM3gKdlVGQ09ESmhBYW9xRlFJZ1JyYUJOcndvVnZY"
    "dVFXZ1I0TWduVUVnaW5pbGFLdzIxbmJ5ZTI4aWVkNmc9Ci0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K"
)
WEBGUI_CRT = (
    "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUI1VENDQVl1Z0F3SUJBZ0lSQUk4OEtodE5YbTl3Z1pLanRNWFc1L2d3Q2dZSUtvWkl6ajBFQXdJd1dqRTQKTURZR0ExVUVDZ3d2Y0daVFpXNX"
    "paU0IzWldKRGIyNW1hV2QxY21GMGIzSWdVMlZzWmkxVGFXZHVaV1FnUTJWeQpkR2xtYVdOaGRHVXhIakFjQmdOVkJBTU1GWEJtVTJWdWMyVXROV1l3WlRGa01tTXpZalJoTlRBZUZ3MHlOakV4Ck1E"
    "RXhNakF3TURCYUZ3MHlOekExTWpBeE1qQXdNREJhTUZveE9EQTJCZ05WQkFvTUwzQm1VMlZ1YzJVZ2QyVmkKUTI5dVptbG5kWEpoZEc5eUlGTmxiR1l0VTJsbmJtVmtJRU5sY25ScFptbGpZWFJsTV"
    "I0d0hBWURWUVFEREJWdwpabE5sYm5ObExUVm1NR1V4WkRKak0ySTBZVFV3V1RBVEJnY3Foa2pPUFFJQkJnZ3Foa2pPUFFNQkJ3TkNBQVFBCnNsbUFUWFBGbUFVY3ZmSU56WWQvNllPeGx3UzllSm1R"
    "d1g5b0ViWTJwbW05Nk4rTVpXa2twQy9jSG1MeHlueVIKS2QweWM1Q3l6UXFLcEtQK2Erdkhvekl3TURBTUJnTlZIUk1CQWY4RUFqQUFNQ0FHQTFVZEVRUVpNQmVDRlhCbQpVMlZ1YzJVdE5XWXdaVE"
    "ZrTW1NellqUmhOVEFLQmdncWhrak9QUVFEQWdOSUFEQkZBaUJGc0RnYk5YblIxRUlECmc1OTd0bkFnYmVNbmFxT09ha3hOV2NOQWN0ZStJZ0loQU1SeTJwaE1peWswM1p6bWFoaUswOTd0anV6RzFp"
    "MjQKdS9XTTl4VDd0MkhRCi0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K"
)
EXPIRED_CRT = (
    "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUJWVENCL0tBREFnRUNBZ0YvTUFvR0NDcUdTTTQ5QkFNQ01EMHhDekFKQmdOVkJBWVRBbFZUTVJRd0VnWUQKVlFRS0RBdEZlR0Z0Y0d4bElFOX"
    "laekVZTUJZR0ExVUVBd3dQUlhoaGJYQnNaU0JTYjI5MElFTkJNQjRYRFRJMQpNVEF3TVRBd01EQXdNRm9YRFRJMk1UQXdNVEF3TURBd01Gb3dHakVZTUJZR0ExVUVBd3dQYjJ4a0xtVjRZVzF3CmJH"
    "VXVZMjl0TUZrd0V3WUhLb1pJemowQ0FRWUlLb1pJemowREFRY0RRZ0FFSG9tMW94Z2k5YnFoRzhRcTVCWkgKVi9UQlFuaWIwZnFMTjdJSlVkZ09GQTZTR2ZidXFVbTdpZGp5TFE3QmR4L1VMb2wrcH"
    "hBNWdtME1WRkVrMkRTSgpCcU1RTUE0d0RBWURWUjBUQVFIL0JBSXdBREFLQmdncWhrak9QUVFEQWdOSUFEQkZBaUVBdkQvclc0M0ZQdHpqClJUYnVZeDZtckNpaTJmNEtKdlNuc2h5Q0xzMlNXNWdD"
    "SUJUeGIxc2hQTklEUWFWdUR2VDQwMFRUdE5MV0dRcGUKVkJwTFo1Y3JrOXlQCi0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K"
)
UTF8_CRT = (
    "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUNBRENDQWFXZ0F3SUJBZ0lCQXpBS0JnZ3Foa2pPUFFRREFqQi9NUXN3Q1FZRFZRUUdFd0pHVWpFV01CUUcKQTFVRUNnd05SWGpEcEcxd2JHVW"
    "d3NVp5WnpFUk1BOEdBMVVFQ3g0SUFOd0FiZ0JwQUhReEdUQVhCZ05WQkFjYwpFQUFBQUV3QUFBQjVBQUFBYndBQUFHNHhGVEFUQmdrckJnRUVBWU95QXdFTUJtTjFjM1J2YlRFVE1CRUdBMVVFCkF3"
    "d0tXbS9EcXlCVXc2bHpkREFnRncweU5qQTJNREV3TURBd01EQmFHQTh5TURVeE1EWXdNVEF3TURBd01Gb3cKZnpFTE1Ba0dBMVVFQmhNQ1JsSXhGakFVQmdOVkJBb01EVVY0dzZSdGNHeGxJTU9XY2"
    "1jeEVUQVBCZ05WQkFzZQpDQURjQUc0QWFRQjBNUmt3RndZRFZRUUhIQkFBQUFCTUFBQUFlUUFBQUc4QUFBQnVNUlV3RXdZSkt3WUJCQUdECnNnTUJEQVpqZFhOMGIyMHhFekFSQmdOVkJBTU1DbHB2"
    "dzZzZ1ZNT3BjM1F3V1RBVEJnY3Foa2pPUFFJQkJnZ3EKaGtqT1BRTUJCd05DQUFTVlN0QXpCbGhWVVUvMkcrMm1wUEVVWDhjbFVPUXdQZk5UTmxlRWdvR09peEdCMFhGSAplM0xvM0tMYy9FVUcxc3"
    "BnK05KZmU5ZENiWW9MeEt6cE5GYkJveEF3RGpBTUJnTlZIUk1CQWY4RUFqQUFNQW9HCkNDcUdTTTQ5QkFNQ0Ewa0FNRVlDSVFDYW9NYytDQ0l4S2RZT0tHbHlmV3ZhUy9Xd1ozVlg3L0NmSlR1UEhJ"
    "M2EKd3dJaEFPWERsYlorbnh5TGR2dnRiSittc2U5aXYyaTJ5VnUzb1dSRzd3TXpYMUZ4Ci0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K"
)
# Empty subject and issuer, alternative name only
NAMELESS_CRT = (
    "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUJGVENCdTZBREFnRUNBZ0VKTUFvR0NDcUdTTTQ5QkFNQ01BQXdIaGNOTWpZd01UQXhNREF3TURBd1doY04KTWpjd01UQXhNREF3TURBd1dqQU"
    "FNRmt3RXdZSEtvWkl6ajBDQVFZSUtvWkl6ajBEQVFjRFFnQUVzR3lVM3oyTApnejFzN1M1cmpmSC9ENThUcFUvZ1dSbm0zd3cvSzN5d2ZrRjhaTXhTKzE4Z2hPYnRuaWdHNklxVFpUVFZFekJZCmJ5"
    "cVlWTjVxTzNEamRLTW1NQ1F3SWdZRFZSMFJBUUgvQkJnd0ZvSVVibUZ0Wld4bGMzTXVaWGhoYlhCc1pTNWoKYjIwd0NnWUlLb1pJemowRUF3SURTUUF3UmdJaEFLZGE0aTZPeHNUSWMxc1pJdEZ1ek"
    "JwSW1LNUljaUNkUzNTQgpJdnZVSXRpQ0FpRUF2ajJtMTdnVEczTEhEWDI2VzNWMjNqdDBRMFNIbnZYbDE1eTVRT0I5aS8wPQotLS0tLUVORCBDRVJUSUZJQ0FURS0tLS0tCg=="
)
ROOT_CRL = (
    "LS0tLS1CRUdJTiBYNTA5IENSTC0tLS0tCk1JSHdNSUdXQWdFQk1Bb0dDQ3FHU000OUJBTUNNRDB4Q3pBSkJnTlZCQVlUQWxWVE1SUXdFZ1lEVlFRS0RBdEYKZUdGdGNHeGxJRTl5WnpFWU1CWUdBMV"
    "VFQXd3UFJYaGhiWEJzWlNCU2IyOTBJRU5CRncweU5qRXhNREV3TURBdwpNREJhRncweU5qRXlNREV3TURBd01EQmFNQ2d3RWdJQmZ4Y05Nall3T1RBeE1EQXdNREF3V2pBU0FnRUZGdzB5Ck5qQTVN"
    "REl3TURBd01EQmFNQW9HQ0NxR1NNNDlCQU1DQTBrQU1FWUNJUUQrZVFlb01KREoybXVNOEhZRWo1Y1kKTWdoaWF0cjZUeGw4dm5zR2dYV1phQUloQUpjMTAxSWUvaGY5cDJ6VFVNZXcxek90dE5ocD"
    "lhVjI0cWJFNURHNAo5L1RjCi0tLS0tRU5EIFg1MDkgQ1JMLS0tLS0K"
)
# Not a key: the module must only tell that a key is stored, never return it
FAKE_PRV = "ZmFrZSBwcml2YXRlIGtleSBmb3IgdGVzdHM="
NOW = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)

CONFIG = """<pfsense>
  <version>24.0</version>
  <system>
    <webgui><protocol>https</protocol><ssl-certref>5f0000000004</ssl-certref></webgui>
    <user><name>alice</name><cert>5f0000000006x</cert><cert>5f0000000005</cert></user>
    <authserver><name>LDAPS</name><type>ldap</type><ldap_urltype>SSL/TLS Encrypted</ldap_urltype><ldap_caref>5f0000000002</ldap_caref></authserver>
    <authserver><name>LDAP</name><type>ldap</type><ldap_urltype>Standard TCP</ldap_urltype><ldap_caref>5f0000000001</ldap_caref></authserver>
  </system>
  <unbound><enable></enable><enablessl></enablessl><sslcertref>5f0000000004</sslcertref></unbound>
  <kea><ha><tls></tls><scertref>5f0000000003</scertref><ccertref>5f0000000006</ccertref></ha></kea>
  <openvpn>
    <openvpn-server><vpnid>1</vpnid><certref>5f0000000003</certref><caref>5f0000000002</caref><crlref>5f0000000009</crlref></openvpn-server>
    <openvpn-client><vpnid>2</vpnid><certref>5f0000000005</certref><caref>5f0000000001</caref></openvpn-client>
  </openvpn>
  <ipsec><phase1><descr>tunnel</descr><certref>5f0000000003</certref><caref>5f0000000001</caref></phase1></ipsec>
  <captiveportal>
    <guest><enable></enable><httpslogin></httpslogin><certref>5f0000000006</certref></guest>
    <lobby><enable></enable><certref>5f0000000003</certref></lobby>
  </captiveportal>
  <installedpackages>
    <package><name>freeradius3</name><plugins><item><type>plugin_certificates</type></item></plugins></package>
  </installedpackages>
  <ca><refid>5f0000000001</refid><descr>Root CA</descr><crt>{ROOT_CA_CRT}</crt><prv>{FAKE_PRV}</prv><serial>3</serial></ca>
  <ca><refid>5f0000000002</refid><descr>Intermediate CA</descr><caref>5f0000000001</caref><crt>{INTER_CA_CRT}</crt><prv></prv></ca>
  <cert><refid>5f0000000003</refid><descr>Server</descr><type>server</type><caref>5f0000000002</caref><crt>{SERVER_CRT}</crt><prv>{FAKE_PRV}</prv></cert>
  <cert>
    <refid>5f0000000004</refid><descr>webConfigurator default</descr><type>server</type><crt>{WEBGUI_CRT}</crt><prv>{FAKE_PRV}</prv>
    <autorenew>enabled</autorenew>
  </cert>
  <cert><refid>5f0000000005</refid><descr>webConfigurator default</descr><type>user</type><caref>5f0000000001</caref><crt>{EXPIRED_CRT}</crt></cert>
  <cert><refid>5f0000000006</refid><descr>Unicode</descr><crt>{UTF8_CRT}</crt><autorenew>disabled</autorenew></cert>
  <cert><refid>5f0000000007</refid><descr>Pending</descr><csr>LS0tLS1CRUdJTiBDRVJUSUZJQ0FURSBSRVFVRVNULS0tLS0K</csr><prv>{FAKE_PRV}</prv></cert>
  <cert><refid>5f0000000008</refid><descr>Broken</descr><crt>bm90IGEgY2VydGlmaWNhdGU=</crt></cert>
  <cert><refid>5f000000000b</refid><descr>Nameless</descr><crt>{NAMELESS_CRT}</crt></cert>
  <crl><refid>5f0000000009</refid><descr>Root CRL</descr><caref>5f0000000001</caref><method>internal</method><text>{ROOT_CRL}</text></crl>
  <crl><refid>5f000000000a</refid><descr>Imported CRL</descr><caref>5f00000000ff</caref><method>existing</method></crl>
</pfsense>""".format(
    ROOT_CA_CRT=ROOT_CA_CRT,
    INTER_CA_CRT=INTER_CA_CRT,
    SERVER_CRT=SERVER_CRT,
    WEBGUI_CRT=WEBGUI_CRT,
    EXPIRED_CRT=EXPIRED_CRT,
    UTF8_CRT=UTF8_CRT,
    NAMELESS_CRT=NAMELESS_CRT,
    ROOT_CRL=ROOT_CRL,
    FAKE_PRV=FAKE_PRV,
)

PACKAGE_USERS = {"cas": {"5f0000000001": ["freeradius"]}, "certs": {"5f0000000003": ["freeradius", "haproxy"], "5f0000000004": ["webgui"]}, "crls": []}

NO_CERTIFICATE = dict(subject=None, issuer=None, self_signed=None, sans=[], serial=None, not_before=None, not_after=None, lifetime=None, days_left=None)
CAS = [
    dict(
        refid="5f0000000001",
        descr="Root CA",
        caref="",
        ca="",
        subject="O=Example Org, CN=Example Root CA, C=US",
        issuer="O=Example Org, CN=Example Root CA, C=US",
        self_signed=True,
        sans=[],
        serial="1",
        not_before="2026-01-01T00:00:00Z",
        not_after="2036-01-01T00:00:00Z",
        lifetime=3652,
        days_left=3320,
        has_private_key=True,
        used_by=["ipsec", "openvpn_client", "freeradius"],
    ),
    dict(
        refid="5f0000000002",
        descr="Intermediate CA",
        caref="5f0000000001",
        ca="Root CA",
        subject="O=Example Org, CN=Example Intermediate CA, C=US",
        issuer="O=Example Org, CN=Example Root CA, C=US",
        self_signed=False,
        sans=[],
        serial="2",
        not_before="2026-02-01T00:00:00Z",
        not_after="2031-02-01T00:00:00Z",
        lifetime=1826,
        days_left=1525,
        has_private_key=False,
        used_by=["ldap", "openvpn_server"],
    ),
]
CERTS = [
    dict(
        refid="5f0000000003",
        descr="Server",
        caref="5f0000000002",
        ca="Intermediate CA",
        type="server",
        autorenew=False,
        subject="emailAddress=admin@example.com, ST=Example State, OU=Security, OU=Network, O=Example Org, L=Example City, CN=fw.example.com, C=US",
        issuer="O=Example Org, CN=Example Intermediate CA, C=US",
        self_signed=False,
        sans=[
            "DNS:fw.example.com",
            "DNS:vpn.example.com",
            "IP Address:192.0.2.1",
            "IP Address:2001:DB8:0:0:0:0:0:1",
            "email:admin@example.com",
            "URI:https://fw.example.com/",
            "DirName:C = US, O = Example Org",
            "Registered ID:1.2.3.4",
        ],
        serial="4660",
        not_before="2026-09-10T00:00:00Z",
        not_after="2027-03-29T00:00:00Z",
        lifetime=200,
        days_left=120,
        has_private_key=True,
        used_by=["ipsec", "kea", "openvpn_server", "freeradius", "haproxy"],
    ),
    dict(
        refid="5f0000000004",
        descr="webConfigurator default",
        caref="",
        ca="",
        type="server",
        autorenew=True,
        subject="O=pfSense webConfigurator Self-Signed Certificate, CN=pfSense-5f0e1d2c3b4a5",
        issuer="O=pfSense webConfigurator Self-Signed Certificate, CN=pfSense-5f0e1d2c3b4a5",
        self_signed=True,
        sans=["DNS:pfSense-5f0e1d2c3b4a5"],
        serial="0x8F3C2A1B4D5E6F708192A3B4C5D6E7F8",
        not_before="2026-11-01T12:00:00Z",
        not_after="2027-05-20T12:00:00Z",
        lifetime=200,
        days_left=173,
        has_private_key=True,
        used_by=["unbound", "webgui"],
    ),
    dict(
        refid="5f0000000005",
        descr="webConfigurator default",
        caref="5f0000000001",
        ca="Root CA",
        type="user",
        autorenew=False,
        subject="CN=old.example.com",
        issuer="O=Example Org, CN=Example Root CA, C=US",
        self_signed=False,
        sans=[],
        serial="127",
        not_before="2025-10-01T00:00:00Z",
        not_after="2026-10-01T00:00:00Z",
        lifetime=365,
        days_left=-58,
        has_private_key=False,
        used_by=["openvpn_client", "user"],
    ),
    dict(
        refid="5f0000000006",
        descr="Unicode",
        caref="",
        ca="",
        type="",
        autorenew=False,
        subject="OU=Ünit, O=Exämple Örg, L=Lyon, CN=Zoë Tést, C=FR, 1.3.6.1.4.1.55555.1=custom",
        issuer="OU=Ünit, O=Exämple Örg, L=Lyon, CN=Zoë Tést, C=FR, 1.3.6.1.4.1.55555.1=custom",
        self_signed=True,
        sans=[],
        serial="3",
        not_before="2026-06-01T00:00:00Z",
        not_after="2051-06-01T00:00:00Z",
        lifetime=9131,
        days_left=8950,
        has_private_key=False,
        used_by=["captiveportal"],
    ),
    dict(refid="5f0000000007", descr="Pending", caref="", ca="", type="", autorenew=False, has_private_key=True, used_by=[], **NO_CERTIFICATE),
    dict(refid="5f0000000008", descr="Broken", caref="", ca="", type="", autorenew=False, has_private_key=False, used_by=[], **NO_CERTIFICATE),
    dict(
        refid="5f000000000b",
        descr="Nameless",
        caref="",
        ca="",
        type="",
        autorenew=False,
        # cert_get_issuer() shows an empty issuer as "unknown", so this one is not self-signed for the pages
        subject="",
        issuer="unknown",
        self_signed=False,
        sans=["DNS:nameless.example.com"],
        serial="9",
        not_before="2026-01-01T00:00:00Z",
        not_after="2027-01-01T00:00:00Z",
        lifetime=365,
        days_left=33,
        has_private_key=False,
        used_by=[],
    ),
]
CRLS = [
    dict(
        refid="5f0000000009",
        descr="Root CRL",
        caref="5f0000000001",
        ca="Root CA",
        method="internal",
        issuer="O=Example Org, CN=Example Root CA, C=US",
        not_before="2026-11-01T00:00:00Z",
        not_after="2026-12-01T00:00:00Z",
        lifetime=30,
        days_left=2,
        revoked=["127", "5"],
        used_by=["openvpn_server"],
    ),
    dict(
        refid="5f000000000a",
        descr="Imported CRL",
        caref="5f00000000ff",
        ca="",
        method="existing",
        issuer=None,
        not_before=None,
        not_after=None,
        lifetime=None,
        days_left=None,
        revoked=[],
        used_by=[],
    ),
]


def without_packages(entries):
    """The entries as the module reports them without the packages' answers."""
    result = []
    for entry in entries:
        entry = dict(entry)
        entry["used_by"] = [user for user in entry["used_by"] if user not in ("freeradius", "haproxy")]
        result.append(entry)
    return result


class TestPFSenseCertInfoModule(TestPFSenseModule):
    module = pfsense_cert_info

    def setUp(self):
        super(TestPFSenseCertInfoModule, self).setUp()
        mock_now = patch.object(pfsense_cert_info, "utc_now", return_value=NOW)
        mock_now.start()
        self.addCleanup(mock_now.stop)
        self.php.side_effect = None
        self.php.return_value = PACKAGE_USERS

    def write_config(self, config):
        with open(self.tmp_file, "w") as config_file:
            config_file.write(config)

    def run_module(self, params):
        with set_module_args(params):
            return self.changed(False)

    def test_reports_every_entry(self):
        self.write_config(CONFIG)
        with patch.object(pfsense_cert_info.AnsibleModule, "warn") as warn:
            result = self.run_module({})

        self.assertEqual(result["cas"], CAS)
        self.assertEqual(result["certs"], CERTS)
        self.assertEqual(result["crls"], CRLS)
        self.assertEqual(result["duplicates"], dict(cas=[], certs=["webConfigurator default"], crls=[]))
        warn.assert_called_once_with("Cannot read the certificate of Broken (5f0000000008)")
        self.php.assert_called_once_with(pfsense_cert_info.PACKAGE_USERS_PHP)
        self.phpshell.assert_not_called()

    def test_check_mode_reports_the_same_without_writing(self):
        self.write_config(CONFIG)
        result = self.run_module({"_ansible_check_mode": True})

        self.assertEqual((result["cas"], result["certs"], result["crls"]), (CAS, CERTS, CRLS))
        with open(self.tmp_file) as config_file:
            self.assertEqual(config_file.read(), CONFIG)
        self.assertFalse(os.path.exists(self.backup_file))

    def test_never_returns_a_private_key(self):
        self.write_config(CONFIG)
        result = self.run_module({})

        text = json.dumps(result)
        self.assertNotIn(FAKE_PRV, text)
        self.assertNotIn("prv", text)
        self.assertNotIn("csr", text)

    def test_filters_by_description_and_refid(self):
        self.write_config(CONFIG)
        for params, cas, certs, crls in (
            ({"descr": "webConfigurator default"}, [], CERTS[1:3], []),
            ({"refid": "5f0000000002"}, CAS[1:2], [], []),
            ({"descr": "Root CRL", "refid": "5f0000000009"}, [], [], CRLS[:1]),
            ({"descr": "Root CRL", "refid": "5f0000000001"}, [], [], []),
            ({"descr": "missing"}, [], [], []),
        ):
            with self.subTest(params=params):
                result = self.run_module(params)
                self.assertEqual((result["cas"], result["certs"], result["crls"]), (cas, certs, crls))
                # duplicates are reported whatever the filters
                self.assertEqual(result["duplicates"]["certs"], ["webConfigurator default"])

    def test_reads_only_the_configuration_without_packages(self):
        self.write_config(CONFIG)
        result = self.run_module({"packages": False})

        self.assertEqual(result["cas"], without_packages(CAS))
        self.assertEqual(result["certs"], without_packages(CERTS))
        self.assertEqual(result["crls"], CRLS)
        self.php.assert_not_called()

    def test_asks_no_package_when_none_registers_a_certificate_plugin(self):
        self.write_config(CONFIG.replace("<type>plugin_certificates</type>", "<type>plugin_xmlrpc_send</type>"))
        result = self.run_module({})

        self.assertEqual(result["certs"], without_packages(CERTS))
        self.php.assert_not_called()

    def test_keeps_a_core_user_once_when_a_package_names_it_too(self):
        self.write_config(CONFIG)
        result = self.run_module({"refid": "5f0000000004"})

        self.assertEqual(result["certs"][0]["used_by"], ["unbound", "webgui"])

    def test_ignores_package_answers_of_the_wrong_type(self):
        self.write_config(CONFIG)
        self.php.return_value = {"cas": [], "certs": "none"}
        result = self.run_module({})

        self.assertEqual(result["cas"], without_packages(CAS))
        self.assertEqual(result["certs"], without_packages(CERTS))

    def test_fails_on_an_invalid_package_answer(self):
        self.write_config(CONFIG)
        self.php.return_value = ["vmx0"]
        with set_module_args({}):
            result = self.failed()

        self.assertEqual(result["msg"], "pfSense returned an invalid list of the certificates used by packages")

    def test_counts_a_service_only_when_it_uses_the_certificate(self):
        def used_by(config, refid):
            self.write_config(config)
            return self.run_module({"refid": refid, "packages": False})["certs"][0]["used_by"]

        cases = (
            # the web GUI over plain HTTP uses no certificate
            ("<protocol>https</protocol>", "<protocol>http</protocol>", "5f0000000004", ["unbound"]),
            # the DNS Resolver uses it only for DNS over TLS, when it is enabled
            ("<enablessl></enablessl>", "", "5f0000000004", ["webgui"]),
            ("<unbound><enable></enable>", "<unbound>", "5f0000000004", ["webgui"]),
            # Kea uses it only with TLS, and the client certificate only with mutual TLS
            ("<ha><tls></tls>", "<ha>", "5f0000000003", ["ipsec", "openvpn_server"]),
            ("<ha><tls></tls>", "<ha><tls></tls><mutualtls></mutualtls>", "5f0000000006", ["captiveportal", "kea"]),
            # a captive portal zone uses it only when enabled with the HTTPS login
            ("<guest><enable></enable>", "<guest>", "5f0000000006", []),
        )
        for old, new, refid, expected in cases:
            with self.subTest(change=new):
                self.assertEqual(used_by(CONFIG.replace(old, new, 1), refid), expected)

    def test_reports_empty_lists_without_certificates(self):
        result = self.run_module({})

        self.assertEqual(result["cas"], [])
        self.assertEqual(result["certs"], [])
        self.assertEqual(result["crls"], [])
        self.assertEqual(result["duplicates"], dict(cas=[], certs=[], crls=[]))
        self.php.assert_not_called()
