/* Exercise file operations with the URL's domain passed to libsmb2. */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <smb2/smb2.h>
#include <smb2/libsmb2.h>

static int transfer(struct smb2_context *smb, const char *path, int upload)
{
    uint8_t buffer[65536];
    int flags = upload ? O_WRONLY | O_CREAT | O_TRUNC : O_RDONLY;
    struct smb2fh *file = smb2_open(smb, path, flags);
    if (!file)
        return -EIO;

    int result = 0;
    for (;;) {
        if (upload) {
            size_t count = fread(buffer, 1, sizeof(buffer), stdin);
            if (count == 0) {
                result = ferror(stdin) ? -EIO : 0;
                break;
            }
            int written = smb2_write(smb, file, buffer, (uint32_t)count);
            if (written < 0 || (size_t)written != count) {
                result = written < 0 ? written : -EIO;
                break;
            }
        } else {
            int read = smb2_read(smb, file, buffer, sizeof(buffer));
            if (read <= 0) {
                result = read;
                break;
            }
            if (fwrite(buffer, 1, (size_t)read, stdout) != (size_t)read) {
                result = -EIO;
                break;
            }
        }
    }

    int closed = smb2_close(smb, file);
    return result == 0 ? closed : result;
}

int main(int argc, char **argv)
{
    int upload = argc == 3 && strcmp(argv[1], "put") == 0;
    int download = argc == 3 && strcmp(argv[1], "get") == 0;
    int stat = argc == 3 && strcmp(argv[1], "stat") == 0;
    if (!upload && !download && !stat) {
        fprintf(stderr, "Usage: %s put|get|stat SMB-URL\n", argv[0]);
        return 2;
    }

    struct smb2_context *smb = smb2_init_context();
    if (!smb)
        return 2;
    struct smb2_url *url = smb2_parse_url(smb, argv[2]);
    const char *stage = "parse URL";
    int result = -EINVAL;
    if (!url || !url->path)
        goto done;

    if (url->domain)
        smb2_set_domain(smb, url->domain);
    smb2_set_security_mode(smb, SMB2_NEGOTIATE_SIGNING_ENABLED);
    stage = "connect share";
    result = smb2_connect_share(smb, url->server, url->share, url->user);
    if (result != 0)
        goto done;

    stage = argv[1];
    if (stat) {
        struct smb2_stat_64 metadata;
        result = smb2_stat(smb, url->path, &metadata);
        if (result == 0)
            printf("size=%" PRIu64 " type=%" PRIu32 " mtime=%" PRIu64 "\n",
                   metadata.smb2_size, metadata.smb2_type, metadata.smb2_mtime);
    } else {
        result = transfer(smb, url->path, upload);
    }
    if (result == 0) {
        stage = "disconnect share";
        result = smb2_disconnect_share(smb);
    }

done:
    if (result != 0)
        fprintf(stderr, "%s failed (%d): %s\n", stage, result, smb2_get_error(smb));
    smb2_destroy_url(url);
    smb2_destroy_context(smb);
    return result != 0;
}
