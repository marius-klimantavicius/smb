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

static int transfer(struct smb2_context *smb, const char *path, int upload,
                    int flush, const char **stage)
{
    uint8_t buffer[65536];
    int flags = upload ? O_WRONLY | O_CREAT | O_TRUNC : O_RDONLY;
    *stage = upload ? "create" : "open";
    struct smb2fh *file = smb2_open(smb, path, flags);
    if (!file)
        return -EIO;

    *stage = upload ? "write" : "read";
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

    if (upload && result == 0 && flush) {
        fprintf(stderr, "create and write passed\n");
        *stage = "flush";
        result = smb2_fsync(smb, file);
        if (result == 0)
            fprintf(stderr, "flush passed\n");
    }

    if (result != 0) {
        fprintf(stderr, "%s failed (%d): %s\n", *stage, result, smb2_get_error(smb));
        smb2_close(smb, file);
        *stage = NULL;
        return result;
    }

    *stage = "close";
    return smb2_close(smb, file);
}

static int stat_file(struct smb2_context *smb, const char *path, int by_handle,
                     const char **stage)
{
    struct smb2_stat_64 metadata;
    int result;
    if (by_handle) {
        *stage = "open";
        struct smb2fh *file = smb2_open(smb, path, O_RDONLY);
        if (!file)
            return -EIO;
        result = smb2_fstat(smb, file, &metadata);
        if (result != 0)
            fprintf(stderr, "fstat failed (%d): %s\n", result, smb2_get_error(smb));
        int closed = smb2_close(smb, file);
        *stage = result == 0 ? "close" : NULL;
        if (result == 0)
            result = closed;
    } else {
        result = smb2_stat(smb, path, &metadata);
    }
    if (result == 0)
        printf("size=%" PRIu64 " type=%" PRIu32 " mtime=%" PRIu64 "\n",
               metadata.smb2_size, metadata.smb2_type, metadata.smb2_mtime);
    return result;
}

int main(int argc, char **argv)
{
    int flush = argc == 3 && strcmp(argv[1], "put-flush") == 0;
    int upload = flush || (argc == 3 && strcmp(argv[1], "put") == 0);
    int download = argc == 3 && strcmp(argv[1], "get") == 0;
    int stat = argc == 3 && strcmp(argv[1], "stat") == 0;
    int fstat = argc == 3 && strcmp(argv[1], "fstat") == 0;
    int unlink = argc == 3 && strcmp(argv[1], "unlink") == 0;
    int rename = argc == 4 && strcmp(argv[1], "rename") == 0;
    if (!upload && !download && !stat && !fstat && !unlink && !rename) {
        fprintf(stderr, "Usage: %s put|put-flush|get|stat|fstat|unlink SMB-URL\n"
                        "       %s rename SMB-URL NEW-SHARE-PATH\n", argv[0], argv[0]);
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
    if (stat || fstat) {
        result = stat_file(smb, url->path, fstat, &stage);
    } else if (rename) {
        result = smb2_rename(smb, url->path, argv[3]);
    } else if (unlink) {
        result = smb2_unlink(smb, url->path);
    } else {
        result = transfer(smb, url->path, upload, flush, &stage);
    }
    if (result == 0) {
        stage = "disconnect share";
        result = smb2_disconnect_share(smb);
    }

done:
    if (result != 0 && stage)
        fprintf(stderr, "%s failed (%d): %s\n", stage, result, smb2_get_error(smb));
    smb2_destroy_url(url);
    smb2_destroy_context(smb);
    return result != 0;
}
