// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// One-shot JSON adapter for OpenSSL's pure ML-DSA EVP interface.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <json-c/json.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>

// An owned protocol field, including its length for binary messages and contexts.
typedef struct {
    unsigned char *data;
    size_t len;
} bytes;

// Unexpected adapter or provider errors fail the batch.
static _Noreturn void fail(const char *operation) {
    fprintf(stderr, "OpenSSL adapter: %s\n", operation);
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

// Decode a required hex field, preserving the empty octet string.
static bytes field(json_object *request, const char *name) {
    json_object *value = json_object_object_get(request, name);
    if (!json_object_is_type(value, json_type_string)) fail(name);
    size_t chars = (size_t)json_object_get_string_len(value);
    bytes result = {OPENSSL_malloc(chars / 2 + 1), chars / 2};
    if (!result.data || chars % 2) fail(name);
    if (chars && !OPENSSL_hexstr2buf_ex(result.data, chars / 2, &result.len,
                                        json_object_get_string(value), '\0')) fail(name);
    return result;
}

// Encode the provider's raw output in the lowercase protocol representation.
static json_object *hex(const unsigned char *data, size_t len) {
    static const char digits[] = "0123456789abcdef";
    char *text = OPENSSL_malloc(2 * len + 1);
    if (!text) fail("hex allocation");
    for (size_t i = 0; i < len; ++i) {
        text[2 * i] = digits[data[i] >> 4];
        text[2 * i + 1] = digits[data[i] & 15];
    }
    text[2 * len] = '\0';
    json_object *value = json_object_new_string(text);
    OPENSSL_free(text);
    return value;
}

// Export a packed public or expanded private key through the provider.
static json_object *export_key(EVP_PKEY *key, const char *name) {
    size_t len;
    if (!EVP_PKEY_get_octet_string_param(key, name, NULL, 0, &len)) fail(name);
    unsigned char *data = OPENSSL_malloc(len);
    if (!data || !EVP_PKEY_get_octet_string_param(key, name, data, len, &len)) fail(name);
    json_object *encoded = hex(data, len);
    OPENSSL_free(data);
    return encoded;
}

// Derive a key from the seed and exercise deterministic or fixed-randomness signing.
static json_object *sign_request(const char *algorithm, json_object *request, bytes msg, bytes ctx) {
    bytes seed = field(request, "seed");
    OSSL_PARAM key_params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, seed.data, seed.len), OSSL_PARAM_END
    };
    EVP_PKEY_CTX *import = EVP_PKEY_CTX_new_from_name(NULL, algorithm, NULL);
    EVP_PKEY *key = NULL;
    if (!import || EVP_PKEY_fromdata_init(import) <= 0 ||
        EVP_PKEY_fromdata(import, &key, EVP_PKEY_KEYPAIR, key_params) <= 0) fail("seed import");
    EVP_PKEY_CTX_free(import);
    OPENSSL_free(seed.data);

    int deterministic = 1;
    bytes rnd = {0};
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx.data, ctx.len),
        OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic), OSSL_PARAM_END
    };
    if (json_object_object_get(request, "rnd")) {
        rnd = field(request, "rnd");
        params[1] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY, rnd.data, rnd.len);
    }
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md) fail("sign context allocation");
    json_object *answer = NULL;
    if (EVP_DigestSignInit_ex(md, NULL, NULL, NULL, NULL, key, params) <= 0) {
        if (ctx.len <= 255) fail("sign init");
        ERR_clear_error();
    } else {
        size_t len = 0;
        if (EVP_DigestSign(md, NULL, &len, msg.data, msg.len) <= 0) fail("signature size");
        unsigned char *sig = OPENSSL_malloc(len);
        if (!sig || EVP_DigestSign(md, sig, &len, msg.data, msg.len) <= 0) fail("sign");
        answer = json_object_new_object();
        json_object_object_add(answer, "pk", export_key(key, OSSL_PKEY_PARAM_PUB_KEY));
        json_object_object_add(answer, "sk", export_key(key, OSSL_PKEY_PARAM_PRIV_KEY));
        json_object_object_add(answer, "sig", hex(sig, len));
        OPENSSL_free(sig);
    }
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    OPENSSL_free(rnd.data);
    return answer;
}

// Import the supplied public key and return the provider's verification result.
static json_object *verify_request(const char *algorithm, size_t pk_size, json_object *request,
                                   bytes msg, bytes ctx) {
    bytes pk = field(request, "pk");
    EVP_PKEY *key = EVP_PKEY_new_raw_public_key_ex(NULL, algorithm, NULL, pk.data, pk.len);
    OPENSSL_free(pk.data);
    if (!key) {
        if (pk.len == pk_size) fail("public key import");
        ERR_clear_error();
        return json_object_new_boolean(0);
    }
    bytes sig = field(request, "sig");
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx.data, ctx.len), OSSL_PARAM_END
    };
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md) fail("verify context allocation");
    int valid = 0;
    if (EVP_DigestVerifyInit_ex(md, NULL, NULL, NULL, NULL, key, params) <= 0) {
        if (ctx.len <= 255) fail("verify init");
    } else {
        valid = EVP_DigestVerify(md, sig.data, sig.len, msg.data, msg.len);
        if (valid < 0) fail("verify");
    }
    ERR_clear_error();
    OPENSSL_free(sig.data);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    return json_object_new_boolean(valid);
}

// Process each operation in the requested parameter set's batch.
int main(int argc, char **argv) {
    if (argc != 2) fail("expected ML-DSA parameter set");
    const char *algorithm;
    size_t pk_size;
    if (!strcmp(argv[1], "44")) { algorithm = "ML-DSA-44"; pk_size = 1312; }
    else if (!strcmp(argv[1], "65")) { algorithm = "ML-DSA-65"; pk_size = 1952; }
    else if (!strcmp(argv[1], "87")) { algorithm = "ML-DSA-87"; pk_size = 2592; }
    else fail("unknown ML-DSA parameter set");

    json_object *requests = json_object_from_fd(STDIN_FILENO);
    if (!json_object_is_type(requests, json_type_array)) fail("expected request array");
    json_object *answers = json_object_new_array();
    for (size_t i = 0; i < json_object_array_length(requests); ++i) {
        json_object *request = json_object_array_get_idx(requests, i);
        const char *op = json_object_get_string(json_object_object_get(request, "op"));
        bytes msg = field(request, "message"), ctx = field(request, "context");
        json_object *answer;
        if (op && !strcmp(op, "sign")) answer = sign_request(algorithm, request, msg, ctx);
        else if (op && !strcmp(op, "verify")) answer = verify_request(algorithm, pk_size, request, msg, ctx);
        else fail("unknown operation");
        json_object_array_add(answers, answer);
        OPENSSL_free(msg.data);
        OPENSSL_free(ctx.data);
    }
    puts(json_object_to_json_string_ext(answers, JSON_C_TO_STRING_PLAIN));
    json_object_put(answers);
    json_object_put(requests);
    return EXIT_SUCCESS;
}
