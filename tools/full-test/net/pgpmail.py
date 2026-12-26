#!/usr/bin/env python3
"""Sends PGP/MIME mail made by GnuPG, as Max, to the test mailbox (M-05 to M-08); `check` opens what the phone sent to Max.

GNUPGHOME holds Max's key pair and the public key of the vault's person.
  pgpmail.py send <to> [encrypted|attachment|altered|nokey|signed ...]
  pgpmail.py check <mailbox>      reads the newest message there and has GnuPG open or verify it
"""
import email, email.policy, hashlib, imaplib, os, smtplib, subprocess, sys
from email.message import EmailMessage
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate, make_msgid

ME = 'max@example.co'
SIG = os.path.expanduser('~/.cache/klavidor-sim/tmp/sig.asc')


def gpg(*args, data=b''):
    r = subprocess.run(['gpg', '--batch', '--yes', '--trust-model', 'always', '--passphrase', '', '--pinentry-mode', 'loopback', *args], input=data, capture_output=True)
    return r.stdout, r.stderr.decode()


def crlf(part):
    return part.as_bytes(policy=email.policy.SMTP)


def head(m, to, subject):
    m['From'], m['To'], m['Subject'] = f'Max Test <{ME}>', to, subject
    m['Date'], m['Message-ID'] = formatdate(localtime=True), make_msgid(domain='example.co')
    return m


def encrypted(to, subject, inner, recipient=None):
    out, err = gpg('--armor', '--sign', '--local-user', ME, '--encrypt', '--recipient', recipient or to, data=crlf(inner))
    assert out, err
    m = head(MIMEMultipart('encrypted', protocol='application/pgp-encrypted'), to, subject)
    v = MIMEApplication(b'Version: 1\r\n', 'pgp-encrypted', email.encoders.encode_7or8bit)
    b = MIMEApplication(out, 'octet-stream', email.encoders.encode_7or8bit, name='encrypted.asc')
    m.attach(v)
    m.attach(b)
    return m


def signed(to, subject, text, altered=False):
    inner = MIMEText(text, 'plain', 'us-ascii')
    out, err = gpg('--armor', '--detach-sign', '--digest-algo', 'SHA256', '--local-user', ME, data=crlf(inner))
    assert out, err
    m = head(MIMEMultipart('signed', protocol='application/pgp-signature', micalg='pgp-sha256'), to, subject)
    if altered:
        inner = MIMEText(text.replace('10', '90'), 'plain', 'us-ascii')
    m.attach(inner)
    m.attach(MIMEApplication(out, 'pgp-signature', email.encoders.encode_7or8bit, name='signature.asc'))
    return m


def send(to, kinds):
    with smtplib.SMTP('127.0.0.1', 3025) as s:
        for k in kinds:
            if k == 'encrypted':
                m = encrypted(to, 'Encrypted for you', MIMEText('Meet at 10 by the harbour. Blåbær.\n', 'plain', 'utf-8'))
            elif k == 'attachment':
                inner = MIMEMultipart()
                inner.attach(MIMEText('The photo is attached.\n', 'plain', 'utf-8'))
                data = open(os.path.expanduser('~/.cache/klavidor-sim/fix/photo.bin'), 'rb').read()
                a = MIMEApplication(data, 'octet-stream', name='photo.bin')
                a['Content-Disposition'] = 'attachment; filename="photo.bin"'
                inner.attach(a)
                print('photo.bin', hashlib.sha256(data).hexdigest())
                m = encrypted(to, 'Encrypted with a photo', inner)
            elif k == 'altered':
                m = signed(to, 'Signed then changed', 'Pay 10 euros.\n', altered=True)
            elif k == 'signed':
                m = signed(to, 'Signed only', 'Pay 10 euros.\n')
            elif k == 'nokey':
                m = encrypted(to, 'For another key', MIMEText('You can not read this.\n'), recipient=ME)
            s.send_message(m, ME, [to], mail_options=['BODY=8BITMIME'])
            print('sent', k)


def check(box):
    with imaplib.IMAP4('127.0.0.1', 3143) as i:
        i.login(box, 'max')
        i.select('INBOX', readonly=True)
        ids = i.search(None, 'ALL')[1][0].split()
        raw = i.fetch(ids[-1], '(RFC822)')[1][0][1]
    m = email.message_from_bytes(raw, policy=email.policy.SMTP)
    print('subject:', m['Subject'], '| type:', m.get_content_type(), '| messages:', len(ids))
    if m.get_content_type() == 'multipart/encrypted':
        body = m.get_payload()[1].get_content()
        out, err = gpg('--decrypt', data=body if isinstance(body, bytes) else body.encode())
        inner = email.message_from_bytes(out, policy=email.policy.SMTP)
        for p in inner.walk():
            if p.get_content_maintype() == 'multipart':
                continue
            c = p.get_content()
            print('part', p.get_content_type(), p.get_filename(), repr(c[:200]) if isinstance(c, str) else hashlib.sha256(c).hexdigest())
    elif m.get_content_type() == 'multipart/signed':
        cut = raw.split(b'--' + m.get_boundary().encode())
        part = cut[1].removeprefix(b'\r\n').removesuffix(b'\r\n')
        sig = m.get_payload()[1].get_content()
        open(SIG, 'wb').write(sig if isinstance(sig, bytes) else sig.encode())
        out, err = gpg('--verify', SIG, '-', data=part)
        print(repr(part[-200:]))
    else:
        out, err = b'', 'not encrypted or signed: ' + repr(m.get_body(('plain', 'html')).get_content()[:300])
    print('\n'.join(l for l in err.splitlines() if 'gpg:' not in l[:4] or 'signature' in l or 'encrypted' in l or 'BAD' in l) or err)


if __name__ == '__main__':
    send(sys.argv[2], sys.argv[3:] or ['encrypted', 'attachment', 'altered', 'nokey', 'signed']) if sys.argv[1] == 'send' else check(sys.argv[2])
