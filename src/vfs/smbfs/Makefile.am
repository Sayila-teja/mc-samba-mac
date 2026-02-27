noinst_LTLIBRARIES = libvfs-smbfs.la

libvfs_smbfs_la_SOURCES = \
	smbfs.c

AM_CPPFLAGS = $(GLIB_CFLAGS) -I$(top_srcdir) -I/opt/homebrew/include

libvfs_smbfs_la_LIBADD = -L/opt/homebrew/lib -lsmbclient
