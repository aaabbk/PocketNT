package com.pocketnt.app;

import android.content.Context;
import android.net.Uri;
import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** An ESD the app can install, whether or not it can also download it. */
class WindowsEsd {
    final String version;   // includes the build when it differs from the download
    final String language;  // of Android's locales that prefer it; zh is Simplified Chinese
    final String name;      // of the language, in the language itself
    final long size;
    private final String sha256;

    WindowsEsd(String version, String language, String name, long size, String sha256) {
        this.version = version;
        this.language = language;
        this.name = name;
        this.size = size;
        this.sha256 = sha256;
    }

    /** For the user: "26H2, English". */
    @Override public String toString() {
        return version + ", " + name;
    }

    static final class Damaged extends IOException {
    }

    interface Progress {
        /** False ends the work. */
        boolean at(long done, long total, boolean waiting);
    }

    /** The connection is not encrypted, and a file from elsewhere can be anything: only these very bytes will do. */
    final void check(Context ctx, Uri file, Progress progress) throws IOException, InterruptedException {
        try (ParcelFileDescriptor f = ctx.getContentResolver().openFileDescriptor(file, "r")) {
            if (f == null) throw new IOException();
            check(f, progress);
        }
    }

    /** Keep the descriptor open when passing this same file to pntsetup, which uses positional reads. */
    final void check(ParcelFileDescriptor f, Progress progress) throws IOException, InterruptedException {
        MessageDigest d;
        try {
            d = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
        FileInputStream in = new FileInputStream(f.getFileDescriptor());
        byte[] b = new byte[1 << 20];
        long at = 0;
        for (int n; (n = in.read(b)) > 0; ) {
            d.update(b, 0, n);
            at += n;
            if (!progress.at(at, size, false)) throw new InterruptedException();
        }
        StringBuilder hex = new StringBuilder();
        for (byte x : d.digest()) hex.append(String.format("%02x", x));
        if (!hex.toString().equals(sha256)) throw new Damaged();
    }
}
