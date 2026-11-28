# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import base64
import unittest
from datetime import datetime, timezone

from ansible_collections.pfsensible.core.plugins.module_utils import x509


def tlv(tag, content):
    """Encode a DER element (short and long length forms)."""
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    size = (len(content).bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + len(content).to_bytes(size, "big") + content


def seq(*items):
    return tlv(0x30, b"".join(items))


def oid(dotted):
    numbers = [int(part) for part in dotted.split(".")]
    body = b""
    for number in [numbers[0] * 40 + numbers[1]] + numbers[2:]:
        chunk = [number & 0x7F]
        number >>= 7
        while number:
            chunk.insert(0, 0x80 | (number & 0x7F))
            number >>= 7
        body += bytes(chunk)
    return tlv(0x06, body)


def name(*attributes):
    return seq(*[tlv(0x31, seq(oid(attribute), tlv(tag, value))) for attribute, tag, value in attributes])


CN_TEST = name(("2.5.4.3", 0x0C, b"test"))


def stored(label, der):
    """Store DER as pfSense does: the base64 of the PEM text."""
    body = base64.b64encode(der)
    lines = [body[i:j] for i, j in zip(range(0, len(body), 64), range(64, len(body) + 64, 64))]
    pem = b"-----BEGIN " + label + b"-----\n" + b"\n".join(lines) + b"\n-----END " + label + b"-----\n"
    return base64.b64encode(pem).decode()


def certificate(serial=b"\x01", version=True, extensions=b"", issuer=CN_TEST, times=(b"260101000000Z", b"270101000000Z")):
    validity = seq(*[tlv(0x17 if len(value) == 13 else 0x18, value) for value in times])
    tbs = (tlv(0xA0, tlv(0x02, b"\x02")) if version else b"") + tlv(0x02, serial) + seq(oid("1.2.840.10045.4.3.2")) + issuer + validity + CN_TEST
    tbs += seq(seq(oid("1.2.840.10045.2.1")), tlv(0x03, b"\x00\x04")) + extensions
    return seq(seq(tbs), seq(oid("1.2.840.10045.4.3.2")), tlv(0x03, b"\x00"))


def san_extension(*names):
    return tlv(0xA3, seq(seq(oid("2.5.29.17"), tlv(0x04, seq(*names)))))


class TestX509(unittest.TestCase):
    def test_reads_a_minimal_certificate(self):
        for version in (True, False):
            with self.subTest(version=version):
                fields = x509.certificate_fields(certificate(version=version))
                self.assertEqual(fields["serial"], "1")
                self.assertEqual(fields["subject"], [("CN", "test")])
                self.assertEqual(fields["issuer"], [("CN", "test")])
                self.assertEqual(fields["not_before"], datetime(2026, 1, 1, tzinfo=timezone.utc))
                self.assertEqual(fields["not_after"], datetime(2027, 1, 1, tzinfo=timezone.utc))
                self.assertEqual(fields["sans"], [])

    def test_reads_utc_and_generalized_times(self):
        for times, expected in (
            ((b"500101000000Z", b"491231235959Z"), (datetime(1950, 1, 1), datetime(2049, 12, 31, 23, 59, 59))),
            ((b"20260101000000Z", b"20510601120000.5Z"), (datetime(2026, 1, 1), datetime(2051, 6, 1, 12))),
        ):
            with self.subTest(times=times):
                fields = x509.certificate_fields(certificate(times=times))
                self.assertEqual((fields["not_before"], fields["not_after"]), tuple(date.replace(tzinfo=timezone.utc) for date in expected))

    def test_refuses_other_time_formats(self):
        for times in ((b"2601010000Z", b"270101000000Z"), (b"260101000000+0100", b"270101000000Z"), (b"260101000000Z", b"2027010100Z")):
            with self.subTest(times=times):
                self.assertRaises(ValueError, x509.certificate_fields, certificate(times=times))

    def test_formats_serial_numbers_as_openssl(self):
        for content, expected in (
            (b"\x00\xff", "255"),
            (b"\xff", "-1"),
            (b"\x7f" + b"\xff" * 15, str(2**127 - 1)),
            (b"\x00\x80" + b"\x00" * 15, "0x80" + "00" * 15),
            (b"\x01" + b"\x00" * 16, "0x01" + "00" * 16),
            (b"\x80" + b"\x00" * 15, "-0x80" + "00" * 15),
        ):
            with self.subTest(content=content):
                self.assertEqual(x509.certificate_fields(certificate(serial=content))["serial"], expected)

    def test_reads_alternative_names(self):
        extensions = san_extension(
            tlv(0x82, b"fw.example.com"),
            tlv(0x87, bytes([198, 51, 100, 7])),
            tlv(0x87, bytes.fromhex("20010db8000000000000000000000001")),
            tlv(0x87, b"\x01\x02\x03"),
            tlv(0x81, b"admin@example.com"),
            tlv(0x86, b"https://fw.example.com/"),
            tlv(0xA4, name(("2.5.4.6", 0x13, b"US"), ("2.5.4.10", 0x0C, b"Example Org"))),
            tlv(0x88, bytes([0x2A, 0x03, 0x04])),
            tlv(0xA0, oid("1.3.6.1.4.1.311.20.2.3") + tlv(0xA0, tlv(0x0C, b"user@example.com"))),
            tlv(0xA0, oid("1.3.6.1.5.5.7.8.7") + tlv(0xA0, tlv(0x16, b"_ldap.example.com"))),
            tlv(0xA0, oid("1.3.6.1.5.5.7.8.5") + tlv(0xA0, tlv(0x0C, "zoë@example.com".encode("utf-8")))),
            tlv(0xA0, oid("1.3.6.1.5.5.7.8.9") + tlv(0xA0, tlv(0x0C, b"mail@example.com"))),
            tlv(0xA0, oid("1.3.6.1.5.5.7.8.8") + tlv(0xA0, tlv(0x0C, b"example.com"))),
            # OpenSSL requires a UTF8String, and an IA5String for SRVName
            tlv(0xA0, oid("1.3.6.1.4.1.311.20.2.3") + tlv(0xA0, tlv(0x16, b"user@example.com"))),
            tlv(0xA0, oid("1.3.6.1.5.5.7.8.7") + tlv(0xA0, tlv(0x0C, b"_ldap.example.com"))),
            tlv(0xA0, oid("1.2.3.4") + tlv(0xA0, tlv(0x0C, b"other"))),
            tlv(0xA3, seq()),
            tlv(0xA5, seq()),
        )
        self.assertEqual(
            x509.certificate_fields(certificate(extensions=extensions))["sans"],
            [
                "DNS:fw.example.com",
                "IP Address:198.51.100.7",
                "IP Address:2001:DB8:0:0:0:0:0:1",
                "IP Address:<invalid length=3>",
                "email:admin@example.com",
                "URI:https://fw.example.com/",
                "DirName:C = US, O = Example Org",
                "Registered ID:1.2.3.4",
                "othername:UPN:user@example.com",
                "othername:SRVName:_ldap.example.com",
                "othername:XmppAddr:zoë@example.com",
                "othername:SmtpUTF8Mailbox:mail@example.com",
                "othername:NAIRealm:example.com",
                "othername:<unsupported>",
                "othername:<unsupported>",
                "othername:<unsupported>",
                "X400Name:<unsupported>",
                "EdiPartyName:<unsupported>",
            ],
        )

    def test_refuses_an_invalid_alternative_name(self):
        for name in (tlv(0x89, b"x"), tlv(0xA0, oid("1.3.6.1.4.1.311.20.2.3")), tlv(0xA0, oid("1.3.6.1.4.1.311.20.2.3") + tlv(0xA0, b""))):
            with self.subTest(name=name):
                self.assertRaises((ValueError, IndexError), x509.certificate_fields, certificate(extensions=san_extension(name)))

    def test_skips_other_extensions(self):
        basic_constraints = seq(oid("2.5.29.19"), tlv(0x01, b"\xff"), tlv(0x04, seq(tlv(0x01, b"\xff"))))
        extensions = tlv(0xA3, seq(basic_constraints, seq(oid("2.5.29.17"), tlv(0x04, seq(tlv(0x82, b"a.example.com"))))))
        self.assertEqual(x509.certificate_fields(certificate(extensions=extensions))["sans"], ["DNS:a.example.com"])

    def test_decodes_directory_strings_and_names_attributes(self):
        attributes = name(
            ("2.5.4.3", 0x1E, "Zoë".encode("utf-16-be")),
            ("2.5.4.10", 0x1C, "Örg".encode("utf-32-be")),
            ("2.5.4.11", 0x14, "Café".encode("latin-1")),
            ("2.5.4.11", 0x13, b"Lab"),
            ("1.2.840.113549.1.9.1", 0x16, b"admin@example.com"),
            ("1.2.3.4", 0x0C, b"custom"),
        )
        fields = x509.certificate_fields(certificate(issuer=attributes))
        self.assertEqual(
            fields["issuer"], [("CN", "Zoë"), ("O", "Örg"), ("OU", "Café"), ("OU", "Lab"), ("emailAddress", "admin@example.com"), ("1.2.3.4", "custom")]
        )
        # cert_get_subject() sorts by attribute name and puts the last one first
        self.assertEqual(x509.format_name(fields["issuer"]), "emailAddress=admin@example.com, OU=Lab, OU=Café, O=Örg, CN=Zoë, 1.2.3.4=custom")
        self.assertEqual(x509.format_name([]), "")

    def test_reads_long_lengths(self):
        long_name = name(("2.5.4.3", 0x0C, b"x" * 300))
        self.assertEqual(x509.certificate_fields(certificate(issuer=long_name))["issuer"], [("CN", "x" * 300)])

    def test_refuses_malformed_data(self):
        for der in (
            b"",
            b"\x30",
            b"\x30\x05\x02\x01",
            b"\x30\x80\x00\x00",
            b"\x30\x85\x00\x00\x00\x00\x01\x00",
            b"\x1f\x01\x00",
            b"\x31\x00",
            seq(seq(tlv(0x02, b"\x01"), seq(), tlv(0x06, b""), seq(), CN_TEST)),
        ):
            with self.subTest(der=der):
                self.assertRaises((ValueError, IndexError), x509.certificate_fields, der)

    def test_reads_crls(self):
        issuer = name(("2.5.4.3", 0x0C, b"Example CA"))
        revoked = seq(seq(tlv(0x02, b"\x7f"), tlv(0x17, b"260901000000Z")), seq(tlv(0x02, b"\x00\x80"), tlv(0x17, b"260902000000Z")))
        algorithm = seq(oid("1.2.840.10045.4.3.2"))
        this_update = tlv(0x17, b"261101000000Z")
        next_update = tlv(0x17, b"261201000000Z")
        for tbs, expected in (
            (
                tlv(0x02, b"\x01") + algorithm + issuer + this_update + next_update + revoked + tlv(0xA0, b""),
                (datetime(2026, 12, 1, tzinfo=timezone.utc), ["127", "128"]),
            ),
            (algorithm + issuer + this_update + revoked, (None, ["127", "128"])),
            (algorithm + issuer + this_update + next_update, (datetime(2026, 12, 1, tzinfo=timezone.utc), [])),
            (algorithm + issuer + this_update, (None, [])),
        ):
            with self.subTest(expected=expected):
                fields = x509.crl_fields(seq(seq(tbs), algorithm, tlv(0x03, b"\x00")))
                self.assertEqual(fields["issuer"], [("CN", "Example CA")])
                self.assertEqual(fields["this_update"], datetime(2026, 11, 1, tzinfo=timezone.utc))
                self.assertEqual((fields["next_update"], fields["revoked"]), expected)

    def test_finds_the_pem_block_in_a_stored_value(self):
        der = certificate()
        self.assertEqual(x509.stored_der(stored(b"CERTIFICATE", der), "CERTIFICATE"), der)
        # the first block with the label, after other blocks
        chain = base64.b64decode(stored(b"X509 CRL", b"\x30\x00")) + base64.b64decode(stored(b"CERTIFICATE", der))
        self.assertEqual(x509.stored_der(base64.b64encode(chain).decode(), "CERTIFICATE"), der)
        self.assertEqual(x509.stored_der(base64.b64encode(chain).decode(), "X509 CRL"), b"\x30\x00")
        for value in (
            None,
            "",
            "not base64!",
            stored(b"CERTIFICATE", der)[:-8],
            stored(b"X509 CRL", der),
            base64.b64encode(b"-----BEGIN CERTIFICATE-----\n@@@@\n-----END CERTIFICATE-----\n").decode(),
        ):
            with self.subTest(value=value):
                self.assertIsNone(x509.stored_der(value, "CERTIFICATE"))

    def test_counts_days_as_php_does(self):
        start = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)
        for end, expected in (
            (datetime(2026, 12, 8, 11, 59, 59, tzinfo=timezone.utc), 9),
            (datetime(2026, 12, 8, 12, tzinfo=timezone.utc), 10),
            (datetime(2026, 11, 28, 0, tzinfo=timezone.utc), 0),
            (datetime(2026, 11, 27, 11, tzinfo=timezone.utc), -1),
        ):
            with self.subTest(end=end):
                self.assertEqual(x509.days_between(start, end), expected)
