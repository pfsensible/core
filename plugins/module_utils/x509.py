# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Read the fields of X.509 certificates and CRLs that the pfSense certificate pages show.

Only the Python standard library is used, as pfSense does not ship a crypto library for Python.
Signatures are not checked: the module only reports what the configuration holds.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import base64
import binascii
import re
from datetime import datetime, timezone

# OpenSSL short names of the name attributes, which openssl_x509_parse() returns to pfSense.
# Other attributes keep their dotted OID (PHP shows them as UNDEF).
NAME_ATTRIBUTES = {
    "2.5.4.3": "CN",
    "2.5.4.4": "SN",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.9": "street",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.12": "title",
    "2.5.4.13": "description",
    "2.5.4.15": "businessCategory",
    "2.5.4.17": "postalCode",
    "2.5.4.18": "postOfficeBox",
    "2.5.4.20": "telephoneNumber",
    "2.5.4.41": "name",
    "2.5.4.42": "GN",
    "2.5.4.43": "initials",
    "2.5.4.44": "generationQualifier",
    "2.5.4.45": "x500UniqueIdentifier",
    "2.5.4.46": "dnQualifier",
    "2.5.4.65": "pseudonym",
    "2.5.4.97": "organizationIdentifier",
    "0.9.2342.19200300.100.1.1": "UID",
    "0.9.2342.19200300.100.1.25": "DC",
    "1.2.840.113549.1.9.1": "emailAddress",
    "1.3.6.1.4.1.311.60.2.1.1": "jurisdictionL",
    "1.3.6.1.4.1.311.60.2.1.2": "jurisdictionST",
    "1.3.6.1.4.1.311.60.2.1.3": "jurisdictionC",
}
SUBJECT_ALT_NAME = "2.5.29.17"
PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----(.+?)-----END \1-----", re.DOTALL)

SEQUENCE = 0x30
SET = 0x31
INTEGER = 0x02
UTF8_STRING = 0x0C
IA5_STRING = 0x16
UTC_TIME = 0x17
GENERALIZED_TIME = 0x18

# The otherName alternative names that OpenSSL 3 prints (GENERAL_NAME_print()), with the string type it requires
OTHER_NAMES = {
    "1.3.6.1.5.5.7.8.9": ("SmtpUTF8Mailbox", UTF8_STRING),
    "1.3.6.1.5.5.7.8.5": ("XmppAddr", UTF8_STRING),
    "1.3.6.1.5.5.7.8.7": ("SRVName", IA5_STRING),
    "1.3.6.1.4.1.311.20.2.3": ("UPN", UTF8_STRING),
    "1.3.6.1.5.5.7.8.8": ("NAIRealm", UTF8_STRING),
}


def _read(data, pos):
    """Return the tag, the content and the end of the DER element at pos."""
    if pos + 2 > len(data):
        raise ValueError("truncated element")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise ValueError("unsupported tag")
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise ValueError("unsupported length")
        start, pos = pos, pos + count
        length = int.from_bytes(data[start:pos], "big")
    end = pos + length
    if end > len(data):
        raise ValueError("truncated element")
    return tag, data[pos:end], end


def _children(content):
    """Return the (tag, content) pairs of the elements in content."""
    items = []
    pos = 0
    while pos < len(content):
        tag, value, pos = _read(content, pos)
        items.append((tag, value))
    return items


def _expect(item, tag):
    if item[0] != tag:
        raise ValueError("unexpected element 0x{0:02x}".format(item[0]))
    return item[1]


def _oid(content):
    """Return an object identifier in dotted form."""
    if not content:
        raise ValueError("empty object identifier")
    numbers = []
    value = 0
    for byte in content:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            numbers.append(value)
            value = 0
    first = min(numbers[0] // 40, 2)
    return ".".join(str(number) for number in [first, numbers[0] - 40 * first] + numbers[1:])


def _string(tag, content):
    """Decode a directory string to text, as OpenSSL's ASN1_STRING_to_UTF8() does."""
    if tag == 0x1E:  # BMPString
        return content.decode("utf-16-be")
    if tag == 0x1C:  # UniversalString
        return content.decode("utf-32-be")
    if tag == 0x0C:  # UTF8String
        return content.decode("utf-8")
    # PrintableString, IA5String, NumericString, VisibleString, and T61String read as Latin-1
    return content.decode("latin-1")


def _name(content):
    """Return the attributes of a Name as (short name, value) pairs, in the order of the certificate."""
    attributes = []
    for relative in _children(content):
        for attribute in _children(_expect(relative, SET)):
            parts = _children(_expect(attribute, SEQUENCE))
            oid = _oid(_expect(parts[0], 0x06))
            attributes.append((NAME_ATTRIBUTES.get(oid, oid), _string(parts[1][0], parts[1][1])))
    return attributes


def format_name(attributes):
    """Format a name as cert_get_subject() and cert_get_issuer() do: by attribute name, last one first."""
    parts = []
    for key in sorted(set(attribute for attribute, value in attributes)):
        for attribute, value in attributes:
            if attribute == key:
                parts.insert(0, "{0}={1}".format(attribute, value))
    return ", ".join(parts)


def _time(item):
    """Return a UTCTime or a GeneralizedTime as an aware datetime."""
    text = item[1].decode("ascii")
    if item[0] == UTC_TIME and re.match(r"^\d{12}Z$", text):
        year = int(text[:2])
        text = "{0}{1}".format(2000 + year if year < 50 else 1900 + year, text[2:])
    elif item[0] != GENERALIZED_TIME or not re.match(r"^\d{14}(\.\d+)?Z$", text):
        raise ValueError("unsupported time")
    return datetime.strptime(text[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)


def _serial(content):
    """Format a serial number as OpenSSL's i2s_ASN1_INTEGER() does: decimal under 128 bits, else hexadecimal."""
    value = int.from_bytes(content, "big", signed=True)
    if abs(value).bit_length() < 128:
        return str(value)
    digits = "{0:X}".format(abs(value))
    return "{0}0x{1}".format("-" if value < 0 else "", "0" * (len(digits) % 2) + digits)


def _ip(content):
    """Format an address as OpenSSL does in alternative names."""
    if len(content) == 4:
        return ".".join(str(byte) for byte in content)
    if len(content) == 16:
        return ":".join("{0:X}".format(int.from_bytes(content[i:j], "big")) for i, j in zip(range(0, 16, 2), range(2, 17, 2)))
    return "<invalid length={0}>".format(len(content))


def _other_name(content):
    """Format an otherName alternative name as OpenSSL 3's GENERAL_NAME_print() does."""
    parts = _children(content)
    oid = _oid(_expect(parts[0], 0x06))
    value = _children(_expect(parts[1], 0xA0))[0]
    label, string_type = OTHER_NAMES.get(oid, (None, None))
    if label is None or value[0] != string_type:
        return "othername:<unsupported>"
    return "othername:{0}:{1}".format(label, value[1].decode("utf-8" if string_type == UTF8_STRING else "latin-1"))


def _alt_names(content):
    """Return the subject alternative names as openssl_x509_parse() prints them."""
    names = []
    for tag, value in _children(_expect(_read(content, 0)[:2], SEQUENCE)):
        number = tag & 0x1F
        if number == 0:
            names.append(_other_name(value))
        elif number == 1:
            names.append("email:" + value.decode("latin-1"))
        elif number == 2:
            names.append("DNS:" + value.decode("latin-1"))
        elif number == 6:
            names.append("URI:" + value.decode("latin-1"))
        elif number == 7:
            names.append("IP Address:" + _ip(value))
        elif number == 4:
            names.append("DirName:" + ", ".join("{0} = {1}".format(key, text) for key, text in _name(_read(value, 0)[1])))
        elif number == 8:
            names.append("Registered ID:" + _oid(value))
        elif number == 3:
            names.append("X400Name:<unsupported>")
        elif number == 5:
            names.append("EdiPartyName:<unsupported>")
        else:
            raise ValueError("unsupported alternative name")
    return names


def certificate_fields(der):
    """Return the subject, issuer, serial, validity and alternative names of a DER certificate."""
    certificate = _children(_expect(_read(der, 0)[:2], SEQUENCE))
    tbs = _children(_expect(certificate[0], SEQUENCE))
    index = 1 if tbs[0][0] == 0xA0 else 0
    validity = _children(_expect(tbs[index + 3], SEQUENCE))
    fields = dict(
        serial=_serial(_expect(tbs[index], INTEGER)),
        issuer=_name(_expect(tbs[index + 2], SEQUENCE)),
        not_before=_time(validity[0]),
        not_after=_time(validity[1]),
        subject=_name(_expect(tbs[index + 4], SEQUENCE)),
        sans=[],
    )
    extensions = index + 6
    for tag, value in tbs[extensions:]:
        if tag != 0xA3:
            continue
        for extension in _children(_expect(_read(value, 0)[:2], SEQUENCE)):
            parts = _children(_expect(extension, SEQUENCE))
            if _oid(_expect(parts[0], 0x06)) == SUBJECT_ALT_NAME:
                fields["sans"] = _alt_names(_expect(parts[-1], 0x04))
    return fields


def crl_fields(der):
    """Return the issuer, the update times and the revoked serial numbers of a DER CRL."""
    crl = _children(_expect(_read(der, 0)[:2], SEQUENCE))
    tbs = _children(_expect(crl[0], SEQUENCE))
    index = 1 if tbs[0][0] == INTEGER else 0
    fields = dict(issuer=_name(_expect(tbs[index + 1], SEQUENCE)), this_update=_time(tbs[index + 2]), next_update=None, revoked=[])
    after_this_update = index + 3
    rest = tbs[after_this_update:]
    if rest and rest[0][0] in (UTC_TIME, GENERALIZED_TIME):
        fields["next_update"] = _time(rest.pop(0))
    if rest and rest[0][0] == SEQUENCE:
        fields["revoked"] = [_serial(_expect(_children(entry[1])[0], INTEGER)) for entry in _children(rest[0][1])]
    return fields


def stored_der(value, label):
    """Return the DER bytes of the first PEM block with this label in a value that pfSense stores in base64."""
    try:
        data = base64.b64decode(value or "", validate=False)
    except (binascii.Error, ValueError):
        return None
    for found_label, body in PEM_RE.findall(data):
        if found_label.decode("ascii") == label:
            try:
                return base64.b64decode(b"".join(body.split()), validate=True)
            except (binascii.Error, ValueError):
                return None
    return None


def days_between(start, end):
    """Return the whole days from start to end, negative when end is earlier, as DateTime::diff() counts them in UTC.

    pfSense counts in its own time zone, so its pages can show one day less or more near a daylight saving change.
    """
    days = int(abs((end - start).total_seconds()) // 86400)
    return -days if start > end else days
