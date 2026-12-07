<?php
// Generates tests/data/c14n_libxml2.json: random namespace-heavy documents canonicalized with
// libxml2's Exclusive C14N through PHP DOM (DOMNode::C14N), used as a differential oracle by
// tests/c14n_differential.rs. Regenerate: php c14n_libxml2.php 2026 500 > c14n_libxml2.json
//
// One known libxml2 deviation is avoided on purpose: libxml2 writes `&` in a namespace URI as
// `&#38;`, while Canonical XML 1.0 §2.3 requires `&amp;` (our output). No URI here contains `&`.
//
// After the random cases it appends fixed oracle cases for Canonical XML 1.0 §2.1: libxml2 fails
// canonicalization on relative namespace URIs (recorded as `"expected": null`) and accepts absolute
// URIs and the `xmlns=""` undeclaration. The header records how many random documents were
// generated, how many libxml2 kept, and how many fixed cases follow.
mt_srand((int)($argv[1] ?? 1));
$N = (int)($argv[2] ?? 2000);
$prefixes = ['a','b','c','ds','saml','x'];
$uris = ['urn:a','urn:b','urn:c','http://www.w3.org/2000/09/xmldsig#','urn:oasis:names:tc:SAML:2.0:assertion','urn:x?y=1','urn:&lt;q&gt;','urn:&quot;q&quot;'];
function rtext() { $parts=['hello',' ','&amp;','&lt;','&gt;','"',"'","\t","\n",'&#13;','é','𝄞',']]&gt;']; $s=''; for($i=0;$i<mt_rand(0,4);$i++) $s.=$parts[mt_rand(0,count($parts)-1)]; return $s; }
function rattrval() { $parts=['v','&amp;','&lt;','&gt;','&quot;',"'",'&#9;','&#10;','&#13;',' ','é']; $s=''; for($i=0;$i<mt_rand(0,3);$i++) $s.=$parts[mt_rand(0,count($parts)-1)]; return $s; }
function gen($depth, &$declared) {
  global $prefixes,$uris;
  $decls=[]; $local = $declared;
  // namespace decls
  for($i=0;$i<mt_rand(0,3);$i++){ $p=$prefixes[mt_rand(0,count($prefixes)-1)]; $u=$uris[mt_rand(0,count($uris)-1)]; $decls["xmlns:$p"]="\"$u\""; $local[$p]=1; }
  $r=mt_rand(0,5);
  if($r==0){ $decls['xmlns']='"urn:d'.mt_rand(0,2).'"'; $local['']=1; }
  elseif($r==1 && isset($local[''])){ $decls['xmlns']='""'; }
  $usable = array_keys(array_filter($local, fn($k)=>$k!=='', ARRAY_FILTER_USE_KEY));
  $pfx = (count($usable)>0 && mt_rand(0,1)) ? $usable[mt_rand(0,count($usable)-1)].':' : '';
  $name = $pfx.'e'.mt_rand(0,3);
  $attrs=[]; $seenAttr=[];
  for($i=0;$i<mt_rand(0,3);$i++){
    $ap = (count($usable)>0 && mt_rand(0,1)) ? $usable[mt_rand(0,count($usable)-1)].':' : '';
    if(mt_rand(0,6)==0) $ap='xml:';
    $an = $ap.(($ap==='xml:')? ['lang','space','base'][mt_rand(0,2)] : 'at'.mt_rand(0,3));
    $attrs[$an]='"'.rattrval().'"';
  }
  if(mt_rand(0,3)==0) $attrs['ID']='"id'.mt_rand(0,1000000).'"';
  $s="<$name";
  foreach($decls as $k=>$v) $s.=" $k=$v";
  foreach($attrs as $k=>$v) $s.=" $k=$v";
  if($depth>4 || mt_rand(0,3)==0) return $s."/>";
  $s.=">";
  for($i=0;$i<mt_rand(0,3);$i++){
    $c=mt_rand(0,5);
    if($c<=2) $s.=gen($depth+1,$local);
    elseif($c==3) $s.=rtext();
    elseif($c==4) $s.='<!--'.str_replace('-','_',rtext()).'-->';
    else $s.='<![CDATA[x<y&z]]>';
  }
  return $s."</$name>";
}
$out=[];
for($n=0;$n<$N;$n++){
  $d=[]; $xml=gen(0,$d);
  $doc=new DOMDocument();
  libxml_use_internal_errors(true);
  if(!@$doc->loadXML($xml)) continue;
  // duplicate attrs after ns resolution etc. are load errors -> skipped
  $els=[]; foreach($doc->getElementsByTagName('*') as $e) $els[]=$e;
  if(!$els) continue;
  // reject docs with duplicate ID values (our parser rejects them)
  $ids=[]; $dup=false; foreach($els as $e){ if($e->hasAttribute('ID')){ $v=$e->getAttribute('ID'); if(isset($ids[$v])) $dup=true; $ids[$v]=1; } }
  if($dup) continue;
  $idx=mt_rand(0,count($els)-1);
  $wc=(bool)mt_rand(0,1);
  $pl=[]; if(mt_rand(0,2)==0){ foreach(array_merge($prefixes,['#default','zz']) as $p) if(mt_rand(0,3)==0) $pl[]=$p; }
  $c=$els[$idx]->C14N(true,$wc,null,$pl ?: null);
  if($c===false) continue;
  $out[]=['xml'=>$xml,'idx'=>$idx,'wc'=>$wc,'pl'=>$pl,'expected'=>$c];
}
$randomRetained=count($out);
$fixed=[
  ['<a:r xmlns:a="relative/path"/>',0],
  ['<r xmlns="relative"/>',0],
  ['<r xmlns:a="urn:ok"><c xmlns:q="../up"/></r>',0],
  ['<r xmlns:a="1bad:scheme"/>',0],
  ['<r xmlns:a="#frag"/>',0],
  ['<r xmlns:a="rel"><c ID="_c"/></r>',1],
  ['<r xmlns="https://example.com/ns"><c xmlns=""/></r>',0],
  ['<a:r xmlns:a="x+y-z.w:opaque"><a:c/></a:r>',0],
];
foreach($fixed as [$xml,$idx]){
  foreach([false,true] as $wc){
    $doc=new DOMDocument();
    if(!$doc->loadXML($xml)) { fwrite(STDERR, "fixed case failed to load: $xml\n"); exit(1); }
    $els=[]; foreach($doc->getElementsByTagName('*') as $e) $els[]=$e;
    $c=@$els[$idx]->C14N(true,$wc);
    $out[]=['xml'=>$xml,'idx'=>$idx,'wc'=>$wc,'pl'=>[],'expected'=>$c===false?null:$c];
  }
}
echo json_encode(['generator'=>'c14n_libxml2.php','php'=>PHP_VERSION,'libxml'=>LIBXML_DOTTED_VERSION,'generated'=>$N,'random_retained'=>$randomRetained,'fixed'=>count($out)-$randomRetained,'cases'=>$out], JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_PRETTY_PRINT), "\n";
