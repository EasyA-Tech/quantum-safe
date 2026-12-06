<?php
$res = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC]); // expect: P2
openssl_public_encrypt($data, $encrypted, $pub); // expect: P1
