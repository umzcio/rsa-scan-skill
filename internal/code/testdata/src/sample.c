RSA *r = RSA_generate_key(2048, RSA_F4, NULL, NULL);
EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
EC_KEY *k = EC_KEY_new_by_curve_name(NID_secp384r1);
EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
DH_generate_key(dh);
