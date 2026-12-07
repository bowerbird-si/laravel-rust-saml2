"""Regenerates the committed fuzz seed corpora from the PHP conformance fixtures.

Run from the repository root:  python3 -I fuzz/make_seeds.py "$PWD"
Seeds: genuine php-saml responses (raw and Base64), XSW-style wrappings, comment splitting,
DTD/PI/duplicate-ID/deep-nesting/namespace-fanout/C14N-amplification shapes, IdP metadata,
DEFLATE zip bombs, HTTP-Redirect queries, SLO messages, RelayState tricks and metadata injection.
"""
import json, base64, zlib, os, sys, re, urllib.parse
root = sys.argv[1]
fx = lambda n: json.load(open(f'{root}/conformance/fixtures/{n}.json'))
def write(target, name, data):
    d = f'{root}/fuzz/corpus/{target}'
    os.makedirs(d, exist_ok=True)
    if isinstance(data, str): data = data.encode()
    open(f'{d}/{name}', 'wb').write(data)

# ---- xml_and_c14n: flags, index, prefixlist, NUL, xml
for c in fx('c14n')['cases']:
    i = c['input']
    flags = 1 if i['with_comments'] in (True, 'True') else 0
    pl = ' '.join(i['inclusive_prefixes'] or [])
    write('xml_and_c14n', i['id'], bytes([flags, 0]) + pl.encode() + b'\0' + i['xml'].encode())
diff = json.load(open(f'{root}/crates/core/tests/data/c14n_libxml2.json'))['cases']
for n, c in enumerate(diff[:40]):
    write('xml_and_c14n', f'libxml2-{n:02d}', bytes([1 if c['wc'] else 0, c['idx']]) + ' '.join(c['pl']).encode() + b'\0' + c['xml'].encode())
hostile = {
    'doctype-xxe': '<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>',
    'doctype-lower': '<!doctype r><r/>',
    'billion-laughs': '<!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><r>&b;</r>',
    'pi': '<r><?pi data?></r>',
    'dup-id': '<r ID="a"><c xml:id="a"/></r>',
    'deep': '<a>' * 200 + '</a>' * 200,
    'ns-fanout': '<r ' + ' '.join(f'xmlns:p{i}="urn:{i}"' for i in range(200)) + '>' + ''.join(f'<k xmlns:q{i}="u"/>' for i in range(200)) + '</r>',
    'amplify': '<r xmlns:a="urn:' + 'x' * 2000 + '"><w>' + '<a:k/>' * 300 + '</w></r>',
    'default-undeclare': '<r xmlns="urn:d"><c xmlns=""><d xmlns="urn:d"/></c></r>',
    'xml-attrs': '<r xml:lang="en" xml:space="preserve"><c xml:base="x"/></r>',
    'signed-like': '<r ID="x"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo/></ds:Signature><v>1</v></r>',
}
for k, v in hostile.items():
    write('xml_and_c14n', k, bytes([2, 1]) + b'#default ds xml xmlns zz\0' + v.encode())

# ---- saml_response: flags, selector, body
resp = fx('response')['cases']
xmls = []
for n, c in enumerate(resp):
    xml = base64.b64decode(c['expected']['saml_response_base64']).decode()
    xmls.append(xml)
    msg_only = c['input']['sign_response'] and not c['input']['sign_assertion']
    flags = 0b001 if msg_only else 0b000
    write('saml_response', f'{c["id"]}-xml', bytes([flags, n]) + xml.encode())
    write('saml_response', f'{c["id"]}-b64', bytes([flags | 0b10000, n]) + c['expected']['saml_response_base64'].encode())
# XSW-style mutations of the assertion-signed fixture
xml = xmls[0]
m = re.search(r'<saml:Assertion.*</saml:Assertion>', xml, re.S)
assertion = m.group(0)
evil = re.sub(r'<ds:Signature.*?</ds:Signature>', '', assertion, flags=re.S).replace('alice@example.com', 'attacker@evil.example').replace('ID="pfx', 'ID="evil')
sig = re.search(r'<ds:Signature.*?</ds:Signature>', assertion, re.S).group(0)
muts = {
    'xsw-sibling-before': xml.replace(assertion, evil + assertion),
    'xsw-extensions': xml.replace(assertion, '<samlp:Extensions>' + assertion + '</samlp:Extensions>' + evil),
    'xsw-advice': xml.replace(assertion, evil.replace('</saml:Assertion>', '<saml:Advice>' + assertion + '</saml:Advice></saml:Assertion>')),
    'xsw-transplant-sig': xml.replace(assertion, evil.replace('</saml:Issuer>', '</saml:Issuer>' + sig, 1)),
    'xsw-object': xml.replace(assertion, evil.replace('</saml:Issuer>', '</saml:Issuer>' + sig.replace('</ds:Signature>', '<ds:Object>' + assertion + '</ds:Object></ds:Signature>'), 1)),
    'comment-split-nameid': xml.replace('>alice@example.com<', '>alice@example.com<!---->.evil.example<', 1),
    'unsigned-only': xml.replace(sig, ''),
    'doctype': '<!DOCTYPE x [<!ENTITY e "alice">]>' + xml,
    'encrypted': xml.replace(assertion, '<saml:EncryptedAssertion><x/></saml:EncryptedAssertion>'),
    'status-nested': xml.replace('status:Success"/>', 'status:Success"><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"/></samlp:StatusCode>', 1),
}
for k, v in muts.items():
    write('saml_response', k, bytes([0, 0]) + v.encode())

# ---- metadata_and_bindings: selector, payload
for c in fx('metadata')['cases']:
    write('metadata_and_bindings', c['input']['id'], b'\0' + c['input']['xml'].encode())
write('metadata_and_bindings', 'meta-js-endpoint', b'\0' + fx('metadata')['cases'][0]['input']['xml'].replace('https://idp.example.com/sso', 'javascript:alert(1)').encode())
zip_bomb = base64.b64encode(zlib.compress(b'<' + b'a' * 2_000_000 + b'/>', 9)[2:-4]).decode()
write('metadata_and_bindings', 'inflate-zip-bomb', b'\1' + zip_bomb.encode())
write('metadata_and_bindings', 'inflate-small', b'\1' + base64.b64encode(zlib.compress(b'<x/>')[2:-4]))
for n, c in enumerate(fx('authn_request')['cases']):
    url = c['expected']['redirect_url']
    q = url.split('?', 1)[1]
    write('metadata_and_bindings', f'query-{n}', b'\2' + q.encode())
    write('metadata_and_bindings', f'slo-{n}', b'\3' + q.encode())
lr = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_lr1" Version="2.0" IssueInstant="2026-12-07T10:39:50Z" Destination="https://sp.example.com/saml2/sls"><saml:Issuer>https://idp.example.com/metadata</saml:Issuer><saml:NameID>alice@example.com</saml:NameID><samlp:SessionIndex>_s1</samlp:SessionIndex></samlp:LogoutRequest>'
lresp = '<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_lp1" Version="2.0" IssueInstant="2026-12-07T10:39:50Z" InResponseTo="_req"><saml:Issuer>https://idp.example.com/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>'
enc = lambda x: urllib.parse.quote(base64.b64encode(zlib.compress(x.encode())[2:-4]).decode(), safe='')
write('metadata_and_bindings', 'slo-request-unsigned', b'\3SAMLRequest=' + enc(lr).encode() + b'&RelayState=%2Fhome')
write('metadata_and_bindings', 'slo-response-unsigned', b'\3SAMLResponse=' + enc(lresp).encode())
write('metadata_and_bindings', 'slo-forged-sig', b'\3SAMLRequest=' + enc(lr).encode() + b'&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256&Signature=AAAA')
write('metadata_and_bindings', 'query-encoded-key', b'\2SAML%52equest=' + enc(lr).encode())
for n, rs in enumerate(['/dashboard', '//evil.example', '\\/evil.example', 'javascript:alert(1)', 'https://app.example.com/x', 'https:app.example.com', 'http://localhost:8080/a', 'https://app.example.com@evil.example/', '/ok\r\nSet-Cookie: a=1', 'data:text/html,x']):
    write('metadata_and_bindings', f'relay-{n}', b'\4' + rs.encode())
write('metadata_and_bindings', 'sp-meta-inject', b'\5' + '"><md:Evil/>\x1furn:x</md:NameIDFormat>\x1furn:b"\x1fa=<b>&c\x1f_id"1'.encode())
print('ok')
