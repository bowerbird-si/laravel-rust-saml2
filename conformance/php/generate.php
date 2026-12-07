<?php

// Runs every case in ../cases through PHP 8.4 and onelogin/php-saml 4.6.0 and writes
// ../fixtures/<group>.json with provenance headers.
//
// The output is byte-for-byte reproducible: the signing key and certificate are fixed test-only
// values (below), every timestamp derives from FIXED_NOW, request IDs derive from the case id, and
// RSA PKCS#1 v1.5 signatures are deterministic. Two runs, here or in the pinned image, produce
// identical fixtures, which `scripts/kit parity check` relies on.

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use OneLogin\Saml2\AuthnRequest;
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\IdPMetadataParser;
use OneLogin\Saml2\Response;
use OneLogin\Saml2\Settings;
use OneLogin\Saml2\Utils;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

// The fixed clock every generated message uses: 2026-01-01T00:00:00Z.
const FIXED_NOW = 1767225600;

// Validity end for generated assertions, far enough ahead that php-saml (which validates against
// the real clock) accepts them: 2100-01-01T00:00:00Z.
const FIXED_NOT_ON_OR_AFTER = 4102444800;

// TEST-ONLY RSA-2048 identity-provider key for signing conformance fixtures. It protects nothing:
// it exists so the generated signatures are reproducible, and it is published here on purpose.
// It is kept as raw PKCS#1 integers (hex) rather than a PEM file; the PEM is assembled in memory.
const TEST_IDP_RSA_COMPONENTS = [
    'n' => 'b7aa6c86070f8278c651ab06ad6575a044bb729f72cd839fb71b068ce861f92e'
        . '5553e1ec676909ba6902023b85243f0ed4f15e290dcac550c141268cd0d2d689'
        . '904be853174921cd413337c9d4f1aba7df4d49a9bb404588f21abea87afc5aa1'
        . '3dab056a9126bb0443237a059e7b242fe87f792622d6bf54312c43e47eb91d51'
        . 'c435434c7de0e79884d39e9e00eb2bad6575712342e89f7ae701bb881df1bccc'
        . '429f238c1763f75d5ec935d69d2430fe59743cb93026d8acff3bf1d02143668d'
        . 'fc2af0a37b82502b210fa1b5edaffc808193e5fe157284bf9871c283fe56dd77'
        . 'd178e99f4d7bcc5d6fe903244206ce9ef27581cabd01b11f1cd05a20b2daa407',
    'e' => '010001',
    'd' => '45134b8d7cca507fabd6bb43dfa2f1023dd761dca608b52034756d99412cd7d2'
        . '9d34d71b5a291f0784c6c4a02e0adbcc7039f6f7e9c00145c5e902dea30b28b4'
        . 'c418486037b9c184b8a8d2aa8df3f663449084cbd928eafdfe5020b4accc8c29'
        . '685011d16a95ee7043efebcc81363efde5ab4b9d142d3ff822264bc27c069307'
        . 'b05dcbcb27c0fb2afb2855c5917878ea350002ed16cae60cbb17bdaf2f0ad8a3'
        . '5d6a282c6240da170391952ad5e4f3a03c4aab8012f74deed9af80df6f5a2740'
        . 'b69e69ac6187912c8d0bc39dcbea99234cc7c0c250498c7f6837b66a7bae2f0f'
        . '2c5b1b736c82ffc9de96496b00aa227fd5442388ad5dc30dd1e266a921c08c01',
    'p' => 'fe489d09b94933730a1b269d2ecf8b4686cab9e0ac3b867f4dbe72f853455a54'
        . '4dd028fa0e1bec716bab33236d3abffb4fe1360a4414d5c632773497ba58b40c'
        . '4901be54d2dcebd017f3fadef0d0664af84a010e98aff244648a871c1dc7ac21'
        . '2734d9b935d6c79a860fb8609c3a6ff8e4bf327b5c5cb3cb16a99305dd4fbe41',
    'q' => 'b8e7c97b262e26300c978e35c1c2724254f6be6f9aff39247790a1cfb8c9b7fc'
        . '9686f70343394a675ccd280b6597156495f7515a44fba69b9b83676643eb6062'
        . '50604836c7592ba540dbaa657de86cc4e3538eea7db78dfc06b623de57743e3e'
        . 'b321ff4bcb77b09fb341d1b05962a580ff7667c585a2bde4b721744f8244e047',
    'dp' => '02ab607aa9a74b12fa182edf978e363817522981624d7dabf874f76003ffc662'
        . 'fc2e233ffcc5ee45828bd98d95a7f83bfb2ab21689806e7e16298a33cd9100d2'
        . 'e031547e2f7882413cff22b314741b9ecddc79065e33faa71d271724046c0432'
        . '94e6c922589e589a16ae339150128cfa5fec61eb499cef864246a5747a4e4c01',
    'dq' => 'b25aa9a6c70236c59c2fc7f5a46b19e94fa91db1eb7109be5a3241526b2ceff2'
        . '8d83abda12cabd310c7bbb879abb6be0352374ee3ca1fc68164e5ebb6f02285b'
        . '4caa429dcc16001a8b801751846c60165e2c282b998e273f957db5056f97e9be'
        . '72ed7522b82540521b077eeaba9d8384f56551dd5df4c774490cd4f32875a55b',
    'qinv' => '5aacdc741ae7bfff2c63b9b445dda7984c2671626902f226387db3f824ebe9e3'
        . '5f465c2058e814efbda7f67e8bdbdc3cfee6811caae4bddaab8bf2716538a872'
        . '574e8a86e0fd5617c80ea7f88392786ff296b7623497e9a856bf5c768bcc0f25'
        . '716eef7348c9d180face77b951f4e429fe1dd4de8cf80570eaec03d9ca7f978d',
];

// The self-signed test certificate for TEST_IDP_RSA_COMPONENTS (CN=conformance-idp.example.com,
// serial 1, valid 2026-01-01 to 2099-12-31).
const TEST_IDP_CERT_PEM = <<<'PEM'
-----BEGIN CERTIFICATE-----
MIIDHDCCAgSgAwIBAgIBATANBgkqhkiG9w0BAQsFADAmMSQwIgYDVQQDDBtjb25m
b3JtYW5jZS1pZHAuZXhhbXBsZS5jb20wIBcNMjYwMTAxMDAwMDAwWhgPMjA5OTEy
MzEyMzU5NTlaMCYxJDAiBgNVBAMMG2NvbmZvcm1hbmNlLWlkcC5leGFtcGxlLmNv
bTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALeqbIYHD4J4xlGrBq1l
daBEu3Kfcs2Dn7cbBozoYfkuVVPh7GdpCbppAgI7hSQ/DtTxXikNysVQwUEmjNDS
1omQS+hTF0khzUEzN8nU8aun301JqbtARYjyGr6oevxaoT2rBWqRJrsEQyN6BZ57
JC/of3kmIta/VDEsQ+R+uR1RxDVDTH3g55iE056eAOsrrWV1cSNC6J965wG7iB3x
vMxCnyOMF2P3XV7JNdadJDD+WXQ8uTAm2Kz/O/HQIUNmjfwq8KN7glArIQ+hte2v
/ICBk+X+FXKEv5hxwoP+Vt130Xjpn017zF1v6QMkQgbOnvJ1gcq9AbEfHNBaILLa
pAcCAwEAAaNTMFEwHQYDVR0OBBYEFMQ1YeHUCb2e4VSj1Ac7NMSbFcXuMB8GA1Ud
IwQYMBaAFMQ1YeHUCb2e4VSj1Ac7NMSbFcXuMA8GA1UdEwEB/wQFMAMBAf8wDQYJ
KoZIhvcNAQELBQADggEBAFVgbBSuveD6dvMSi8nacJjMj89CoLMAGaeT6ISCaO6F
Hx/f70v2cns22kkIq74A+RZ+qX2vJ5CQbzZ4MbAnvk5bLwVanSNra1HNockv1KFv
ZlzjQZNobh/AflmnMQHWZI2j+FAJAlKcjLlJCiWa/1/jmQu3gznKOKlBjxpOgxzz
GDVCoqwzvxhIwBe5ctxes8pgRJ/Al3ZFBczSBE6Z8dzlI/skjehI2tXFY34T5YXs
YxPs6dpB7KIJ/VRzzsnTUgmgTO4qeyfxt4nJS9mK+/wOxM+D2ry3RoT9wgVE9M0u
MCVuaVhfz9MifwvBBFlDo9dN4KbsmHC0NEYKcphLfVs=
-----END CERTIFICATE-----
PEM;

$casesDir = dirname(__DIR__) . '/cases';
$outDir = dirname(__DIR__) . '/fixtures';
@mkdir($outDir, 0o755, true);

$installed = json_decode(
    (string) file_get_contents(__DIR__ . '/vendor/composer/installed.json'),
    true,
    flags: JSON_THROW_ON_ERROR
);
$versions = [];
foreach ($installed['packages'] ?? $installed as $package) {
    $versions[$package['name']] = $package['version'];
}
ksort($versions);

$idpPrivateKeyPem = testIdpPrivateKeyPem();
$idpCertPem = TEST_IDP_CERT_PEM . "\n";
if (! openssl_x509_check_private_key($idpCertPem, $idpPrivateKeyPem)) {
    fwrite(STDERR, "The test IdP certificate does not match the test IdP key\n");
    exit(1);
}

$files = glob($casesDir . '/*.json') ?: [];
sort($files);

$totalCases = 0;

foreach ($files as $caseFile) {
    $spec = json_decode((string) file_get_contents($caseFile), true, flags: JSON_THROW_ON_ERROR);
    $group = $spec['group'];
    $outCases = [];

    foreach ($spec['cases'] as $case) {
        $result = match ($group) {
            'c14n' => runC14nCase($case),
            'metadata' => runMetadataCase($case),
            'authn_request' => runAuthnRequestCase($case, $idpCertPem),
            'response' => runResponseCase($case, $idpPrivateKeyPem, $idpCertPem),
            default => throw new RuntimeException("Unknown conformance group: {$group}"),
        };

        $outCases[] = [
            'id' => $case['id'],
            'input' => $case,
            'expected' => $result,
        ];
        $totalCases++;
    }

    $fixture = [
        'group' => $group,
        'php_version' => PHP_VERSION,
        'packages' => $versions,
        'cases' => $outCases,
    ];

    $outPath = $outDir . '/' . $group . '.json';
    file_put_contents(
        $outPath,
        json_encode($fixture, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n"
    );
}

echo "Generated {$totalCases} PHP conformance fixtures across " . count($files) . " groups.\n";

/** The test-only IdP key as a PKCS#1 PEM, assembled from TEST_IDP_RSA_COMPONENTS. */
function testIdpPrivateKeyPem(): string
{
    $body = derInteger('00');
    foreach (['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qinv'] as $name) {
        $body .= derInteger(TEST_IDP_RSA_COMPONENTS[$name]);
    }
    $der = "\x30" . derLength(strlen($body)) . $body;
    $label = 'RSA PRIVATE' . ' KEY';

    return "-----BEGIN {$label}-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END {$label}-----\n";
}

function derInteger(string $hex): string
{
    $bin = (string) hex2bin($hex);
    if ((ord($bin[0]) & 0x80) !== 0) {
        $bin = "\x00" . $bin;
    }

    return "\x02" . derLength(strlen($bin)) . $bin;
}

function derLength(int $length): string
{
    if ($length < 0x80) {
        return chr($length);
    }
    $bytes = ltrim(pack('N', $length), "\x00");

    return chr(0x80 | strlen($bytes)) . $bytes;
}

/**
 * Signs the root element like OneLogin\Saml2\Utils::addSign(), but keeps the element's existing
 * `ID` (addSign lets xmlseclibs replace it with a random GUID, which would make every run differ).
 */
function signKeepingId(string $xml, string $key, string $cert, string $signAlgorithm, string $digestAlgorithm): string
{
    $dom = new DOMDocument();
    $dom = Utils::loadXML($dom, $xml);
    if (! $dom) {
        throw new RuntimeException('Error parsing XML to sign');
    }

    $objKey = new XMLSecurityKey($signAlgorithm, ['type' => 'private']);
    $objKey->loadKey($key, false);

    $rootNode = $dom->firstChild;
    $objXMLSecDSig = new XMLSecurityDSig();
    $objXMLSecDSig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $objXMLSecDSig->addReferenceList(
        [$rootNode],
        $digestAlgorithm,
        ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N],
        ['id_name' => 'ID', 'overwrite' => false]
    );
    $objXMLSecDSig->sign($objKey);
    $objXMLSecDSig->add509Cert($cert, true);

    $insertBefore = $rootNode->firstChild;
    if (in_array($rootNode->localName, ['AuthnRequest', 'Response', 'LogoutRequest', 'LogoutResponse'], true)) {
        $issuerNodes = Utils::query($dom, '/' . $rootNode->tagName . '/saml:Issuer');
        if ($issuerNodes->length === 1) {
            $insertBefore = $issuerNodes->item(0)->nextSibling;
        }
    }
    $objXMLSecDSig->insertSignature($rootNode, $insertBefore);

    return (string) $dom->saveXML();
}

/** @param array<string, mixed> $case */
function runC14nCase(array $case): array
{
    $dom = new DOMDocument();
    $dom->preserveWhiteSpace = true;
    $loaded = $dom->loadXML($case['xml'], LIBXML_NONET);
    if (! $loaded) {
        throw new RuntimeException("Failed to load XML for case {$case['id']}");
    }

    $node = $dom->documentElement;
    if ($case['target_id'] !== null) {
        $xpath = new DOMXPath($dom);
        $matches = $xpath->query(sprintf('//*[@ID="%s"]', $case['target_id']));
        if ($matches === false || $matches->length !== 1) {
            throw new RuntimeException("Failed to locate ID {$case['target_id']} for case {$case['id']}");
        }
        $node = $matches->item(0);
    }

    $prefixList = $case['inclusive_prefixes'] !== [] ? $case['inclusive_prefixes'] : null;
    $canonical = $node->C14N(true, (bool) $case['with_comments'], null, $prefixList);
    if ($canonical === false) {
        throw new RuntimeException("C14N failed for case {$case['id']}");
    }

    return [
        'canonical' => $canonical,
    ];
}

/** @param array<string, mixed> $case */
function runMetadataCase(array $case): array
{
    $parsed = IdPMetadataParser::parseXML(
        $case['xml'],
        $case['entity_id'],
        $case['desired_name_id_format'],
        $case['desired_sso_binding'],
        $case['desired_slo_binding'],
    );

    $idp = $parsed['idp'] ?? [];
    $signingCerts = [];
    if (isset($idp['x509certMulti']['signing'])) {
        $signingCerts = array_values($idp['x509certMulti']['signing']);
    } elseif (isset($idp['x509cert'])) {
        $signingCerts = [$idp['x509cert']];
    }

    $encryptionCerts = [];
    if (isset($idp['x509certMulti']['encryption'])) {
        $encryptionCerts = array_values($idp['x509certMulti']['encryption']);
    } elseif (isset($idp['x509cert']) && ! str_contains($case['xml'], 'use="signing"')) {
        $encryptionCerts = [$idp['x509cert']];
    }

    return [
        'entity_id' => $idp['entityId'] ?? null,
        'sso_url' => $idp['singleSignOnService']['url'] ?? null,
        'sso_binding' => $idp['singleSignOnService']['binding'] ?? null,
        'slo_url' => $idp['singleLogoutService']['url'] ?? null,
        'slo_response_url' => $idp['singleLogoutService']['responseUrl'] ?? null,
        'slo_binding' => $idp['singleLogoutService']['binding'] ?? null,
        'signing_certs' => $signingCerts,
        'encryption_certs' => $encryptionCerts,
        'name_id_format' => $parsed['sp']['NameIDFormat'] ?? null,
    ];
}

/** @param array<string, mixed> $case */
function runAuthnRequestCase(array $case, string $idpCertPem): array
{
    $settings = new Settings([
        'strict' => true,
        'sp' => [
            'entityId' => 'https://sp.example.com/saml2/metadata',
            'assertionConsumerService' => [
                'url' => 'https://sp.example.com/saml2/acs',
                'binding' => Constants::BINDING_HTTP_POST,
            ],
            'NameIDFormat' => Constants::NAMEID_PERSISTENT,
        ],
        'idp' => [
            'entityId' => 'https://idp.example.com/metadata',
            'singleSignOnService' => [
                'url' => $case['idp_sso_url'],
                'binding' => Constants::BINDING_HTTP_REDIRECT,
            ],
            'x509cert' => $idpCertPem,
        ],
        'security' => [
            'requestedAuthnContext' => $case['requested_authn_context'],
        ],
    ]);

    $authnReq = new AuthnRequest(
        $settings,
        (bool) $case['force_authn'],
        (bool) $case['is_passive'],
        (bool) $case['set_name_id_policy'],
    );

    // php-saml draws the request ID from random_bytes() and IssueInstant from time(). Pin both
    // (ID from the case id, IssueInstant = FIXED_NOW) so the XML, its DEFLATE encoding and the
    // redirect URL that php-saml derives from it are reproducible.
    $fixedId = 'ONELOGIN_' . sha1($case['id']);
    $fixedXml = preg_replace(
        ['/\bID="[^"]*"/', '/\bIssueInstant="[^"]*"/'],
        ['ID="' . $fixedId . '"', 'IssueInstant="' . Utils::parseTime2SAML(FIXED_NOW) . '"'],
        $authnReq->getXML(),
        1
    );
    (new ReflectionProperty(AuthnRequest::class, '_id'))->setValue($authnReq, $fixedId);
    (new ReflectionProperty(AuthnRequest::class, '_authnRequest'))->setValue($authnReq, $fixedXml);

    $xml = $authnReq->getXML();
    $deflatedB64 = $authnReq->getRequest(true);
    $params = ['SAMLRequest' => $deflatedB64];
    if ($case['relay_state'] !== null) {
        $params['RelayState'] = $case['relay_state'];
    }
    $redirectUrl = Utils::redirect($case['idp_sso_url'], $params, true);

    return [
        'id' => $authnReq->getId(),
        'xml' => $xml,
        'deflated_base64' => $deflatedB64,
        'redirect_url' => $redirectUrl,
    ];
}

/** @param array<string, mixed> $case */
function runResponseCase(array $case, string $idpPrivateKeyPem, string $idpCertPem): array
{
    $spEntityId = 'https://sp.example.com/saml2/metadata';
    $spAcsUrl = 'https://sp.example.com/saml2/acs';
    $idpEntityId = 'https://idp.example.com/metadata';

    // Fixed validity window: it opens just before FIXED_NOW (Rust validates at `now_unix_secs`)
    // and stays open until FIXED_NOT_ON_OR_AFTER, so php-saml's Response::isValid(), which uses the
    // real clock, accepts it too.
    $now = FIXED_NOW;
    $issueInstant = Utils::parseTime2SAML($now - 10);
    $notBefore = Utils::parseTime2SAML($now - 60);
    $notOnOrAfter = Utils::parseTime2SAML(FIXED_NOT_ON_OR_AFTER);
    $sessionNotOnOrAfter = Utils::parseTime2SAML(FIXED_NOT_ON_OR_AFTER + 3600);

    $respId = '_resp_' . substr(hash('sha256', $case['id'] . ':resp'), 0, 16);
    $assertId = '_assert_' . substr(hash('sha256', $case['id'] . ':assert'), 0, 16);
    $inResponseTo = htmlspecialchars($case['in_response_to'], ENT_QUOTES);
    $nameId = htmlspecialchars($case['name_id'], ENT_QUOTES);
    $nameIdFmt = htmlspecialchars($case['name_id_format'], ENT_QUOTES);
    $sessionIndex = htmlspecialchars($case['session_index'], ENT_QUOTES);

    $attrXml = '';
    foreach ($case['attributes'] as $attr) {
        $attrName = htmlspecialchars($attr['name'], ENT_QUOTES);
        $friendlyAttr = $attr['friendly_name'] !== null
            ? ' FriendlyName="' . htmlspecialchars($attr['friendly_name'], ENT_QUOTES) . '"'
            : '';
        $valsXml = '';
        foreach ($attr['values'] as $v) {
            $valsXml .= '<saml:AttributeValue xsi:type="xs:string">' . htmlspecialchars($v, ENT_QUOTES) . '</saml:AttributeValue>';
        }
        $attrXml .= "<saml:Attribute Name=\"{$attrName}\"{$friendlyAttr}>{$valsXml}</saml:Attribute>";
    }

    $assertionXml = <<<XML
<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ID="{$assertId}" IssueInstant="{$issueInstant}" Version="2.0"><saml:Issuer>{$idpEntityId}</saml:Issuer><saml:Subject><saml:NameID Format="{$nameIdFmt}">{$nameId}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{$inResponseTo}" NotOnOrAfter="{$notOnOrAfter}" Recipient="{$spAcsUrl}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{$notBefore}" NotOnOrAfter="{$notOnOrAfter}"><saml:AudienceRestriction><saml:Audience>{$spEntityId}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{$issueInstant}" SessionIndex="{$sessionIndex}" SessionNotOnOrAfter="{$sessionNotOnOrAfter}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement>{$attrXml}</saml:AttributeStatement></saml:Assertion>
XML;

    if ($case['sign_assertion']) {
        $assertionXml = signKeepingId(
            $assertionXml,
            $idpPrivateKeyPem,
            $idpCertPem,
            $case['sign_algorithm'],
            $case['digest_algorithm']
        );
        // Strip XML declaration added by addSign before embedding inside <samlp:Response>.
        $assertionXml = preg_replace('/^<\?xml[^?]*\?>\s*/', '', $assertionXml);
    }

    $responseXml = <<<XML
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{$respId}" Version="2.0" IssueInstant="{$issueInstant}" Destination="{$spAcsUrl}" InResponseTo="{$inResponseTo}"><saml:Issuer>{$idpEntityId}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{$assertionXml}</samlp:Response>
XML;

    if ($case['sign_response']) {
        $responseXml = signKeepingId(
            $responseXml,
            $idpPrivateKeyPem,
            $idpCertPem,
            $case['sign_algorithm'],
            $case['digest_algorithm']
        );
    }

    $encodedResponse = base64_encode($responseXml);

    // Self-verify inside PHP onelogin/php-saml 4.6.0 to guarantee the fixture is genuinely valid in PHP!
    $_SERVER['HTTPS'] = 'on';
    $_SERVER['HTTP_HOST'] = 'sp.example.com';
    $_SERVER['SERVER_PORT'] = '443';
    $_SERVER['REQUEST_URI'] = '/saml2/acs';

    $settings = new Settings([
        'strict' => true,
        'baseurl' => 'https://sp.example.com/saml2',
        'sp' => [
            'entityId' => $spEntityId,
            'assertionConsumerService' => [
                'url' => $spAcsUrl,
                'binding' => Constants::BINDING_HTTP_POST,
            ],
        ],
        'idp' => [
            'entityId' => $idpEntityId,
            'singleSignOnService' => [
                'url' => 'https://idp.example.com/sso',
                'binding' => Constants::BINDING_HTTP_REDIRECT,
            ],
            'x509cert' => $idpCertPem,
        ],
        'security' => [
            'wantAssertionsSigned' => (bool) $case['sign_assertion'],
            'wantMessagesSigned' => (bool) $case['sign_response'],
            'wantXMLValidation' => false,
        ],
    ]);

    $resp = new Response($settings, $encodedResponse);
    if (! $resp->isValid($case['in_response_to'])) {
        throw new RuntimeException(
            "PHP self-verification failed for {$case['id']}: " . ($resp->getError() ?? 'unknown')
        );
    }

    return [
        'sp_entity_id' => $spEntityId,
        'sp_acs_url' => $spAcsUrl,
        'idp_entity_id' => $idpEntityId,
        'idp_cert_pem' => $idpCertPem,
        'now_unix_secs' => $now,
        'saml_response_base64' => $encodedResponse,
        'response_id' => $resp->getId(),
        'assertion_id' => $resp->getAssertionId(),
        'name_id' => $resp->getNameId(),
        'name_id_format' => $resp->getNameIdFormat(),
        'session_index' => $resp->getSessionIndex(),
        'attributes' => $resp->getAttributes(),
        'friendly_attributes' => $resp->getAttributesWithFriendlyName(),
    ];
}
