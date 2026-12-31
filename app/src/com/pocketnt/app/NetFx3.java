package com.pocketnt.app;

import android.app.AlertDialog;
import android.app.ProgressDialog;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.widget.Toast;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

/** Upgrade an existing root without replacing it. The guest requests a picker, never an arbitrary path or a download. */
final class NetFx3 {
    static final int PICK = 35;
    private static final String TITLE = ".NET Framework 3.5";
    private static boolean working; // UI thread

    private NetFx3() { }

    static void choose(PanelActivity a) {
        if (working || a.isFinishing() || a.isDestroyed()) return;
        try {
            a.startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), PICK);
        } catch (ActivityNotFoundException e) {
            Toast.makeText(a, R.string.error_no_chooser, Toast.LENGTH_LONG).show();
        }
    }

    @SuppressWarnings("deprecation")
    static void install(PanelActivity a, Uri uri) {
        if (working || a.isFinishing() || a.isDestroyed()) return;
        working = true;
        File root = a.session.kernel.root();
        AtomicBoolean stopped = new AtomicBoolean();
        ProgressDialog progress = new ProgressDialog(a);
        progress.setTitle(TITLE);
        progress.setProgressStyle(ProgressDialog.STYLE_HORIZONTAL);
        progress.setMessage(a.getString(R.string.work_check));
        progress.setMax(100);
        progress.setProgressNumberFormat(null);
        progress.setCancelable(false);
        progress.setButton(AlertDialog.BUTTON_NEGATIVE, a.getString(R.string.cancel), (d, w) -> stopped.set(true));
        progress.show();
        new Thread(() -> {
            String error = null;
            File staging = new File(a.getFilesDir(), "netfx3.new");
            try {
                try (ParcelFileDescriptor f = a.getContentResolver().openFileDescriptor(uri, "r")) {
                    if (f == null) throw new IOException(a.getString(R.string.error_open));
                    WindowsEsd image = WindowsImage.ofSize(f.getStatSize());
                    if (image == null) throw new WindowsEsd.Damaged();
                    SharedPreferences prefs = a.getSharedPreferences("app", Context.MODE_PRIVATE);
                    String version = prefs.getString("windows version", null);
                    if (version != null && !version.equals("from rootfs.tar") &&
                            (!image.version.equals(version) || !image.language.equals(prefs.getString("windows language", image.language))))
                        throw new WindowsEsd.Damaged();
                    int[] shown = {-1};
                    image.check(f, (done, size, waiting) -> {
                        int percent = (int) (done * 100 / size);
                        if (shown[0] != percent) {
                            shown[0] = percent;
                            a.runOnUiThread(() -> { if (progress.isShowing()) progress.setProgress(percent); });
                        }
                        return !stopped.get() && !a.isDestroyed();
                    });
                    a.runOnUiThread(() -> {
                        if (!progress.isShowing()) return;
                        progress.setIndeterminate(true);
                        progress.setMessage(a.getString(R.string.work_install));
                    });
                    Kernel.deleteTree(staging);
                    if (!staging.mkdir()) throw new IOException("mkdir " + staging);
                    String edition = null;
                    for (String line : Unpacker.run(a, f, p -> !stopped.get(), null, "list", "-")) {
                        String[] fields = line.split("\t", -1);
                        if (fields.length >= 7 && fields[1].equals(WindowsImage.EDITION) && fields[4].equals("12") && fields[6].equals("Client")) {
                            edition = fields[0];
                            break;
                        }
                    }
                    if (edition == null) throw new WindowsEsd.Damaged();
                    Unpacker.run(a, f, p -> !stopped.get(), null, "add", "-", edition, staging.getAbsolutePath(), "netfx3", root.getAbsolutePath());
                }
                if (!stopped.get() && !a.isDestroyed()) {
                    File from = new File(staging, "Windows/WinSxS"), to = new File(root, "Windows/WinSxS");
                    merge(from, to, false); // reject conflicts before moving any file
                    merge(from, to, true);
                }
            } catch (InterruptedException e) {
                stopped.set(true);
            } catch (WindowsEsd.Damaged e) {
                error = a.getString(R.string.netfx3_image);
            } catch (IOException | RuntimeException e) {
                error = a.getString(R.string.netfx3_failure, e.getMessage());
            } finally {
                Kernel.deleteTree(staging);
            }
            String why = error;
            a.runOnUiThread(() -> {
                working = false;
                if (a.isDestroyed() || a.isFinishing()) return;
                progress.dismiss();
                if (stopped.get()) return;
                if (why != null) {
                    new AlertDialog.Builder(a).setTitle(TITLE).setMessage(why).setPositiveButton(R.string.close, null).show();
                    return;
                }
                Toast.makeText(a, R.string.netfx3_check, Toast.LENGTH_LONG).show();
                a.launch("pntshell.exe\tnetfx3-test");
            });
        }, "pocketnt-netfx3").start();
    }

    // A fresh root usually has no such directory: publish it in one rename. If a VC installer was here first,
    // publish each DLL before its manifest and never replace a file with different contents.
    static void merge(File from, File to, boolean publish) throws IOException {
        if (Files.isSymbolicLink(to.toPath())) throw new IOException("link " + to);
        if (!to.exists()) {
            if (publish) Files.move(from.toPath(), to.toPath());
        } else if (from.isDirectory() && to.isDirectory()) {
            File[] files = from.listFiles();
            if (files == null) throw new IOException("list " + from);
            for (File f : files) if (!f.getName().equals("Manifests")) merge(f, new File(to, f.getName()), publish);
            File manifests = new File(from, "Manifests");
            if (manifests.isDirectory()) merge(manifests, new File(to, "Manifests"), publish);
        } else if (!from.isFile() || !to.isFile() || from.length() != to.length() ||
                !Arrays.equals(Files.readAllBytes(from.toPath()), Files.readAllBytes(to.toPath()))) {
            throw new IOException("conflict: " + to);
        }
    }
}
