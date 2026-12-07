<?php

// Runs every case in ../cases through PHP 8.4 and onelogin/php-saml 4.6.0 and writes
// ../fixtures/<group>.json with provenance headers. No private keys are ever written to disk.

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use OneLogin\Saml2\AuthnRequest;
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\IdPMetadataParser;
use OneLogin\Saml2\Response;
use OneLogin\Saml2\Settings;
use OneLogin\Saml2\Utils;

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

// Ephemeral in-memory 2048-bit RSA keypair & self-signed cert for signing response fixtures.
// Only the public certificate PEM is exported into fixtures; the private key never leaves memory.
$rsaKey = openssl_pkey_new([
    'private_key_bits' => 2048,
    'private_key_type' => OPENSSL_KEYTYPE_RSA,
]);
if ($rsaKey === false) {
    fwrite(STDERR, "Failed to generate ephemeral RSA keypair\n");
    exit(1);
}
$csr = openssl_csr_new(['commonName' => 'conformance-idp.example.com'], $rsaKey);
$x509 = openssl_csr_sign($csr, null, $rsaKey, 3650, ['digest_alg' => 'sha256']);
openssl_pkey_export($rsaKey, $idpPrivateKeyPem);
openssl_x509_export($x509, $idpCertPem);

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

    // Fixed validation window centered on current time so php-saml Response::isValid() validates now,
    // and Rust validates deterministically at `now_unix_secs`.
    $now = time();
    $issueInstant = Utils::parseTime2SAML($now - 10);
    $notBefore = Utils::parseTime2SAML($now - 60);
    $notOnOrAfter = Utils::parseTime2SAML($now + 3600);
    $sessionNotOnOrAfter = Utils::parseTime2SAML($now + 7200);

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
        $assertionXml = Utils::addSign(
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
        $responseXml = Utils::addSign(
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
