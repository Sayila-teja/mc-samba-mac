#include <config.h>

/* Standard C Libraries */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <utime.h>

/* External Libraries */
#include <libsmbclient.h>
#include <glib.h> 

/* Midnight Commander Core Headers */
#include "lib/global.h"
#include "lib/vfs/vfs.h"
#include "lib/vfs/utilvfs.h"
#include "lib/vfs/path.h"

/* Midnight Commander GUI Headers */
#include "lib/widget.h"       
#include "lib/widget/wtools.h" 

#define SMBFS_NAME "smbfs"

/* =========================================================================
 * 1. GLOBAL VARIABLES AND STRUCTURES
 * ========================================================================= */

/* Wrappers for network file and directory handles. */
struct smb_dir_handle { 
    SMBCFILE *fd; 
};

struct smb_file_handle { 
    SMBCFILE *fd; 
    char *url; 
};

/* Global context for managing network state. */
static SMBCCTX *global_ctx = NULL;

/* VFS class structures for function registration. */
static struct vfs_class smbfs_subclass;
static struct vfs_class *vfs_smbfs_ops = &smbfs_subclass;

/* Forward declaration. */
void vfs_init_smbfs(void);


/* =========================================================================
 * 2. HELPER FUNCTIONS AND AUTHENTICATION
 * ========================================================================= */

/* Ensures the target URL begins with the required smb prefix. */
static void fix_url(const char *input, char *output, size_t size) {
    const char *real_start = strstr(input, "smb://");
    if (real_start) {
        snprintf(output, size, "%s", real_start);
    } else {
        snprintf(output, size, "smb://%s", input);
    }
}

/* Parses a hidden local credentials file for silent login. */
static void load_credentials_from_file(char *un, int unlen, char *pw, int pwlen) {
    char *homedir = getenv("HOME");
    if (!homedir) return;

    char filepath[1024];
    snprintf(filepath, sizeof(filepath), "%s/.smbcredentials", homedir);

    FILE *f = fopen(filepath, "r");
    if (!f) return; 

    char line[256];
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = 0;

        if (strncmp(line, "username=", 9) == 0 && !un[0]) {
            strncpy(un, line + 9, unlen - 1);
            un[unlen - 1] = '\0';
        } else if (strncmp(line, "password=", 9) == 0 && !pw[0]) {
            strncpy(pw, line + 9, pwlen - 1);
            pw[pwlen - 1] = '\0';
        }
    }
    fclose(f);
}

/* Authentication callback. Attempts silent login first before falling back to UI prompts. */
static void smbfs_auth_fn(SMBCCTX *c, const char *srv, const char *shr,
                          char *wg, int wglen, char *un, int unlen,
                          char *pw, int pwlen) {
    (void)c; (void)srv; (void)shr;
    
    strncpy(wg, "WORKGROUP", wglen - 1);
    
    if (!un[0] || !pw[0]) {
        load_credentials_from_file(un, unlen, pw, pwlen);
    }

    if (!un[0]) {
        char *res = input_dialog("SMB Auth", "Enter Username:", "smb-user", "", 0);
        if (res) {
            strncpy(un, res, unlen - 1);
            un[unlen - 1] = '\0';
            g_free(res);
        }
    }
    if (!pw[0]) {
        char *res = input_dialog("SMB Auth", "Enter Password:", "smb-pass", "", 0);
        if (res) {
            strncpy(pw, res, pwlen - 1);
            pw[pwlen - 1] = '\0';
            g_free(res);
        }
    }
}


/* =========================================================================
 * 3. CONNECTION INITIALIZATION AND CLEANUP
 * ========================================================================= */

/* Initializes the network engine and sets protocol limits and debugging. */
static int smbfs_init(struct vfs_class *me) {
    (void)me;
    global_ctx = smbc_new_context();
    if (!global_ctx) return 0;
    
    int debug_level = 0;
    if (getenv("SMB_DEBUG")) debug_level = atoi(getenv("SMB_DEBUG"));
    smbc_setDebug(global_ctx, debug_level);
    
    smbc_setFunctionAuthDataWithContext(global_ctx, smbfs_auth_fn);
    smbc_setOptionProtocols(global_ctx, "SMB2", "SMB3");
    smbc_setTimeout(global_ctx, 10000);
    
    if (!smbc_init_context(global_ctx)) {
        smbc_free_context(global_ctx, 1);
        return 0;
    }
    return 1;
}

/* Terminates the network context and frees memory on exit. */
static void smbfs_done(struct vfs_class *me) {
    (void)me;
    if (global_ctx) {
        smbc_free_context(global_ctx, 1);
        global_ctx = NULL;
    }
}


/* =========================================================================
 * 4. CORE FILE IO
 * ========================================================================= */

/* Maps POSIX flags to SMB flags and establishes a network file connection. */
static void *smbfs_open(const vfs_path_t *vpath, int flags, mode_t mode) {
    char url[1024];
    fix_url(vfs_path_as_str(vpath), url, sizeof(url));
    
    int smb_flags = 0;
    int access_mode = flags & O_ACCMODE;
    if (access_mode == O_RDONLY) smb_flags = O_RDONLY;
    else if (access_mode == O_WRONLY) smb_flags = O_WRONLY;
    else if (access_mode == O_RDWR) smb_flags = O_RDWR;

    if (flags & O_CREAT) smb_flags |= O_CREAT;
    if (flags & O_EXCL)  smb_flags |= O_EXCL;
    if (flags & O_TRUNC) smb_flags |= O_TRUNC;
    if (flags & O_APPEND) smb_flags |= O_APPEND;

    SMBCFILE *fd = smbc_getFunctionOpen(global_ctx)(global_ctx, url, smb_flags, mode);
    if (!fd) return NULL;

    struct smb_file_handle *handle = g_new0(struct smb_file_handle, 1);
    handle->fd = fd;
    handle->url = g_strdup(url);
    smbc_getFunctionLseek(global_ctx)(global_ctx, fd, 0, SEEK_SET);
    
    return handle;
}

static ssize_t smbfs_read(void *data, char *buffer, size_t count) {
    struct smb_file_handle *handle = (struct smb_file_handle *)data;
    return smbc_getFunctionRead(global_ctx)(global_ctx, handle->fd, buffer, count);
}

static ssize_t smbfs_write(void *data, const char *buffer, size_t count) {
    struct smb_file_handle *handle = (struct smb_file_handle *)data;
    return smbc_getFunctionWrite(global_ctx)(global_ctx, handle->fd, (void *)buffer, count);
}

/* Repositions the file offset pointer for random access. */
static off_t smbfs_lseek(void *data, off_t offset, int whence) {
    struct smb_file_handle *handle = (struct smb_file_handle *)data;
    return smbc_getFunctionLseek(global_ctx)(global_ctx, handle->fd, offset, whence);
}

static int smbfs_close(void *data) {
    struct smb_file_handle *handle = (struct smb_file_handle *)data;
    int ret = smbc_getFunctionClose(global_ctx)(global_ctx, handle->fd);
    g_free(handle->url);
    g_free(handle);
    return ret;
}


/* =========================================================================
 * 5. FILE STATISTICS
 * ========================================================================= */

/* Queries network metadata for a given path and defines directory types. */
static int smbfs_stat(const vfs_path_t *vpath, struct stat *buf) {
    char url[1024];
    fix_url(vfs_path_as_str(vpath), url, sizeof(url));
    memset(buf, 0, sizeof(struct stat));
    
    if (smbc_getFunctionStat(global_ctx)(global_ctx, url, buf) < 0) return -1;
    
    buf->st_mode |= S_IRWXU;
    if (!S_ISDIR(buf->st_mode) && !S_ISREG(buf->st_mode)) buf->st_mode |= S_IFDIR;
    return 0;
}

/* Queries network metadata using an active file handle. */
static int smbfs_fstat(void *data, struct stat *buf) { 
    struct smb_file_handle *handle = (struct smb_file_handle *)data;
    
    if (smbc_getFunctionFstat(global_ctx)(global_ctx, handle->fd, buf) == 0) {
        if (buf->st_size > 0) return 0;
    }
    
    memset(buf, 0, sizeof(struct stat));
    if (smbc_getFunctionStat(global_ctx)(global_ctx, handle->url, buf) < 0) return -1;
    
    buf->st_mode |= S_IRWXU;
    if (!S_ISDIR(buf->st_mode) && !S_ISREG(buf->st_mode)) buf->st_mode |= S_IFDIR;
    return 0;
}


/* =========================================================================
 * 6. DIRECTORY OPERATIONS
 * ========================================================================= */

static void *smbfs_opendir(const vfs_path_t *vpath) {
    char url[1024];
    fix_url(vfs_path_as_str(vpath), url, sizeof(url));
    SMBCFILE *fd = smbc_getFunctionOpendir(global_ctx)(global_ctx, url);
    if (!fd) return NULL;
    
    struct smb_dir_handle *handle = g_new0(struct smb_dir_handle, 1);
    handle->fd = fd;
    return handle;
}

/* Reads directory contents and maps network shares to standard directory types. */
static struct vfs_dirent *smbfs_readdir(void *data) {
    struct smb_dir_handle *handle = (struct smb_dir_handle *)data;
    struct smbc_dirent *entry;
    
    while (1) {
        entry = smbc_getFunctionReaddir(global_ctx)(global_ctx, handle->fd);
        if (!entry) return NULL; 
        if (strcmp(entry->name, ".") != 0 && strcmp(entry->name, "..") != 0) break; 
    }
    
    struct vfs_dirent *vfs_entry = g_new0(struct vfs_dirent, 1);
    vfs_entry->d_name_str = g_string_new(entry->name);
    vfs_entry->d_name = vfs_entry->d_name_str->str;
    vfs_entry->d_ino = 1;
    
    if (entry->smbc_type == SMBC_DIR || 
        entry->smbc_type == SMBC_FILE_SHARE || 
        entry->smbc_type == SMBC_WORKGROUP || 
        entry->smbc_type == SMBC_SERVER) {
        vfs_entry->d_type = DT_DIR;
    } else {
        vfs_entry->d_type = DT_REG;
    }
    
    return vfs_entry;
}

static int smbfs_closedir(void *data) {
    struct smb_dir_handle *handle = (struct smb_dir_handle *)data;
    smbc_getFunctionClosedir(global_ctx)(global_ctx, handle->fd);
    g_free(handle);
    return 0;
}

static int smbfs_mkdir(const vfs_path_t *vpath, mode_t mode) {
    char url[1024];
    fix_url(vfs_path_as_str(vpath), url, sizeof(url));
    return smbc_getFunctionMkdir(global_ctx)(global_ctx, url, mode);
}

static int smbfs_unlink(const vfs_path_t *vpath) {
    char url[1024];
    fix_url(vfs_path_as_str(vpath), url, sizeof(url));
    return smbc_getFunctionUnlink(global_ctx)(global_ctx, url);
}

static int smbfs_rmdir(const vfs_path_t *vpath) {
    char url[1024];
    fix_url(vfs_path_as_str(vpath), url, sizeof(url));
    return smbc_getFunctionRmdir(global_ctx)(global_ctx, url);
}

static int smbfs_rename(const vfs_path_t *vpath1, const vfs_path_t *vpath2) {
    char url1[1024], url2[1024];
    fix_url(vfs_path_as_str(vpath1), url1, sizeof(url1));
    fix_url(vfs_path_as_str(vpath2), url2, sizeof(url2));
    return smbc_getFunctionRename(global_ctx)(global_ctx, url1, global_ctx, url2);
}


/* =========================================================================
 * 7. ADVANCED ATTRIBUTE MANIPULATION
 * ========================================================================= */

static int smbfs_chmod(const vfs_path_t *vpath, mode_t mode) { 
    char url[1024];
    fix_url(vfs_path_as_str(vpath), url, sizeof(url));
    return smbc_getFunctionChmod(global_ctx)(global_ctx, url, mode);
}

/* Safe dummy function. Returns success without modifying ownership to prevent cross platform permission corruption. */
static int smbfs_chown(const vfs_path_t *vpath, uid_t owner, gid_t group) { 
    (void)vpath; (void)owner; (void)group; 
    return 0; 
}

/* Preserves file creation and modification dates during network transfers. */
static int smbfs_utime(const vfs_path_t *vpath, mc_timesbuf_t *times) { 
    char url[1024];
    fix_url(vfs_path_as_str(vpath), url, sizeof(url));
    
    const struct timespec *ts = (const struct timespec *)times;
    struct timeval tv[2];
    
    tv[0].tv_sec = ts[0].tv_sec;
    tv[0].tv_usec = ts[0].tv_nsec / 1000;
    
    tv[1].tv_sec = ts[1].tv_sec;
    tv[1].tv_usec = ts[1].tv_nsec / 1000;
    
    return smbc_getFunctionUtimes(global_ctx)(global_ctx, url, tv);
}

/* Dummy implementations for unsupported actions. */
static int smbfs_readlink(const vfs_path_t *vpath, char *buf, size_t size) { (void)vpath; (void)buf; (void)size; return -1; }
static int smbfs_symlink(const vfs_path_t *vpath1, const vfs_path_t *vpath2) { (void)vpath1; (void)vpath2; return -1; }
static int smbfs_link(const vfs_path_t *vpath1, const vfs_path_t *vpath2) { (void)vpath1; (void)vpath2; return -1; }
static int smbfs_mknod(const vfs_path_t *vpath, mode_t mode, dev_t dev) { (void)vpath; (void)mode; (void)dev; return -1; }
static int smbfs_ctl(void *data, int ctlop, void *arg) { (void)data; (void)ctlop; (void)arg; return 0; }
static int smbfs_setctl(const vfs_path_t *vpath, int ctlop, void *arg) { (void)vpath; (void)ctlop; (void)arg; return 0; }
static int smbfs_dummy(const vfs_path_t *vpath) { (void)vpath; return 0; }
static void smbfs_fill_names(struct vfs_class *me, fill_names_f func) { (void)me; (void)func; }


/* =========================================================================
 * 8. VFS REGISTRATION
 * ========================================================================= */

/* Maps implemented subroutines to the VFS function table. */
void vfs_init_smbfs(void) {
    vfs_init_class(&smbfs_subclass, SMBFS_NAME, VFSF_REMOTE, "smb");
    
    vfs_smbfs_ops->init = smbfs_init;
    vfs_smbfs_ops->done = smbfs_done;
    
    vfs_smbfs_ops->open = smbfs_open;
    vfs_smbfs_ops->read = smbfs_read;
    vfs_smbfs_ops->write = smbfs_write;
    vfs_smbfs_ops->close = smbfs_close;
    vfs_smbfs_ops->lseek = smbfs_lseek; 
    
    vfs_smbfs_ops->opendir = smbfs_opendir;
    vfs_smbfs_ops->readdir = smbfs_readdir;
    vfs_smbfs_ops->closedir = smbfs_closedir;
    
    vfs_smbfs_ops->stat = smbfs_stat;
    vfs_smbfs_ops->lstat = smbfs_stat;
    vfs_smbfs_ops->fstat = smbfs_fstat;

    vfs_smbfs_ops->chmod = smbfs_chmod;
    vfs_smbfs_ops->chown = smbfs_chown;
    vfs_smbfs_ops->utime = smbfs_utime;

    vfs_smbfs_ops->mkdir = smbfs_mkdir;
    vfs_smbfs_ops->unlink = smbfs_unlink;
    vfs_smbfs_ops->rmdir = smbfs_rmdir;
    vfs_smbfs_ops->rename = smbfs_rename;
    
    vfs_smbfs_ops->readlink = smbfs_readlink;
    vfs_smbfs_ops->symlink = smbfs_symlink;
    vfs_smbfs_ops->link = smbfs_link;
    vfs_smbfs_ops->mknod = smbfs_mknod;
    vfs_smbfs_ops->ctl = smbfs_ctl;
    vfs_smbfs_ops->setctl = smbfs_setctl;

    vfs_smbfs_ops->fill_names = smbfs_fill_names;
    vfs_smbfs_ops->chdir = smbfs_dummy;
    
    vfs_register_class(vfs_smbfs_ops);
}
