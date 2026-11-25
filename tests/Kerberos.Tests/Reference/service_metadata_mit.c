/* Writes one ordinary MIT Kerberos AP-REQ using the disposable test cache. */
#include <krb5.h>
#include <stdio.h>
#include <stdlib.h>

static void check(krb5_context context, krb5_error_code code)
{
    if (code != 0) {
        const char *message = krb5_get_error_message(context, code);
        fprintf(stderr, "MIT Kerberos: %s\n", message);
        krb5_free_error_message(context, message);
        exit(EXIT_FAILURE);
    }
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fputs("usage: service_metadata_mit <service-principal@realm>\n", stderr);
        return EXIT_FAILURE;
    }

    krb5_context context = NULL;
    check(NULL, krb5_init_context(&context));

    krb5_ccache cache;
    krb5_creds target = {0};
    krb5_creds *issued;
    krb5_auth_context authentication = NULL;
    krb5_data request = {0};
    check(context, krb5_cc_default(context, &cache));
    check(context, krb5_cc_get_principal(context, cache, &target.client));
    check(context, krb5_parse_name(context, argv[1], &target.server));
    check(context, krb5_get_credentials(context, 0, cache, &target, &issued));
    check(context, krb5_mk_req_extended(context, &authentication, AP_OPTS_USE_SUBKEY, NULL, issued, &request));

    int status = fwrite(request.data, 1, request.length, stdout) == request.length && fflush(stdout) == 0
        ? EXIT_SUCCESS : EXIT_FAILURE;
    krb5_free_data_contents(context, &request);
    krb5_auth_con_free(context, authentication);
    krb5_free_creds(context, issued);
    krb5_free_cred_contents(context, &target);
    krb5_cc_close(context, cache);
    krb5_free_context(context);
    return status;
}
