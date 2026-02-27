#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "../include/samba-4.0/libsmbclient.h"

// **Authentication Callback**
static void auth_callback(const char *server, const char *share, char *workgroup, int max_workgroup,
                          char *username, int max_username, char *password, int max_password) {
    strncpy(username, "Administrator", max_username - 1);
    strncpy(password, "Dubai@2022", max_password - 1);
    strncpy(workgroup, "WORKGROUP", max_workgroup - 1);
}

// **List Files in SMB Share**
void list_smb_files(const char *path) {
    smbc_init(auth_callback, 0);  // Initialize SMB with auth callback

    printf("📂 Attempting to list files in: %s\n", path);

    // **Open SMB directory**
    SMBCFILE *dir = smbc_opendir(path);
    if (!dir) {
        fprintf(stderr, "❌ smbc_opendir failed: %s (errno: %d)\n", strerror(errno), errno);
        return;
    }

    struct smbc_dirent *entry;
    printf("📂 Files in SMB Share:\n");

    // **Read directory contents**
    while ((entry = smbc_readdir(dir)) != NULL) {
        if (entry->smbc_type == SMBC_FILE || entry->smbc_type == SMBC_DIR || entry->smbc_type == SMBC_LINK) {
            printf("  - %s\n", entry->name);
        }
    }

    // **Close the directory**
    smbc_closedir(dir);
}

int main() {
    // **Specify SMB Share Path**
    const char *smb_path = "smb://192.168.2.45/Temp/";

    list_smb_files(smb_path);

    return 0;
}