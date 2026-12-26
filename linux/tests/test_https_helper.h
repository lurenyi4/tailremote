#pragma once

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Create an in-memory self-signed EC P-256 TLS server context for 127.0.0.1 and
 * write its PEM certificate to cert_path (for CURL_CA_BUNDLE). */
static inline SSL_CTX *test_https_create_ctx(const char *cert_path) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!kctx) return NULL;
    EVP_PKEY *pkey = NULL;
    bool ok = EVP_PKEY_keygen_init(kctx) == 1 &&
              EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1) == 1 &&
              EVP_PKEY_keygen(kctx, &pkey) == 1 && pkey != NULL;
    EVP_PKEY_CTX_free(kctx);
    if (!ok) return NULL;

    X509 *cert = X509_new();
    if (!cert) {
        EVP_PKEY_free(pkey);
        return NULL;
    }
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), -60);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
    X509_set_pubkey(cert, pkey);

    X509_NAME *name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"127.0.0.1", -1, -1, 0);
    X509_set_issuer_name(cert, name);

    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, cert, cert, NULL, NULL, 0);
    X509_EXTENSION *ext_bc = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_basic_constraints, "critical,CA:TRUE");
    if (ext_bc) {
        X509_add_ext(cert, ext_bc, -1);
        X509_EXTENSION_free(ext_bc);
    }
    X509_EXTENSION *ext_san = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_subject_alt_name, "IP:127.0.0.1");
    if (ext_san) {
        X509_add_ext(cert, ext_san, -1);
        X509_EXTENSION_free(ext_san);
    }

    if (X509_sign(cert, pkey, EVP_sha256()) <= 0) {
        X509_free(cert);
        EVP_PKEY_free(pkey);
        return NULL;
    }

    FILE *fp = fopen(cert_path, "w");
    if (!fp || PEM_write_X509(fp, cert) != 1) {
        if (fp) fclose(fp);
        X509_free(cert);
        EVP_PKEY_free(pkey);
        return NULL;
    }
    fclose(fp);

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx ||
        SSL_CTX_use_certificate(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(ctx, pkey) != 1) {
        SSL_CTX_free(ctx);
        X509_free(cert);
        EVP_PKEY_free(pkey);
        return NULL;
    }
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return ctx;
}

static inline void test_https_serve_json(SSL_CTX *ctx, int cfd, const char *body) {
    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        close(cfd);
        return;
    }
    SSL_set_fd(ssl, cfd);
    if (SSL_accept(ssl) == 1) {
        char req[1024];
        (void)SSL_read(ssl, req, sizeof(req));
        const char *b = body ? body : "{}";
        char resp[2048];
        int n = snprintf(resp, sizeof(resp),
                         "HTTP/1.1 200 OK\r\n"
                         "Content-Type: application/json\r\n"
                         "Content-Length: %zu\r\n"
                         "Connection: close\r\n\r\n%s",
                         strlen(b), b);
        if (n > 0) {
            (void)SSL_write(ssl, resp, n);
        }
        SSL_shutdown(ssl);
    }
    SSL_free(ssl);
    close(cfd);
}
