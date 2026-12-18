// Decompiles functions of the current Ghidra program.
// Usage (script args): <output-directory> <targets-file|all> <output-filename>
// targets-file: one entry address (e.g. 140001000) or function-name substring per line.
// Lines starting with # are ignored. An empty file or "all" decompiles every non-thunk,
// non-external function.
//@category TurboFlash
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;

public class DecompileFunctions extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) {
            printerr("Usage: DecompileFunctions.java <output-directory> <targets-file|all> <output-filename>");
            return;
        }
        File outDir = new File(args[0]);
        outDir.mkdirs();
        String targetsArg = args[1];
        File outFile = new File(outDir, args[2]);

        boolean all = targetsArg.equalsIgnoreCase("all");
        Set<String> entrySet = new HashSet<>();
        List<String> nameSubs = new ArrayList<>();
        if (!all) {
            for (String line : Files.readAllLines(Paths.get(targetsArg), StandardCharsets.UTF_8)) {
                String t = line.trim();
                if (t.isEmpty() || t.startsWith("#")) continue;
                t = t.toLowerCase(Locale.ROOT);
                if (t.matches("(0x)?[0-9a-f]+")) {
                    entrySet.add(t.startsWith("0x") ? t.substring(2) : t);
                } else {
                    nameSubs.add(t);
                }
            }
        }

        DecompInterface ifc = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        ifc.setOptions(opts);
        if (!ifc.openProgram(currentProgram)) {
            printerr("Decompiler could not open program: " + ifc.getLastMessage());
            return;
        }

        int total = 0, ok = 0, failed = 0, matched = 0;
        FunctionManager fm = currentProgram.getFunctionManager();
        try (PrintWriter w = new PrintWriter(new OutputStreamWriter(
                new FileOutputStream(outFile), StandardCharsets.UTF_8))) {
            w.println("/* TurboFlash Ghidra decompilation export");
            w.println(" * Program: " + currentProgram.getName());
            w.println(" * Executable: " + currentProgram.getExecutablePath());
            w.println(" * Language: " + currentProgram.getLanguageID());
            w.println(" * Targets: " + targetsArg);
            w.println(" */");
            FunctionIterator it = fm.getFunctions(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Function f = it.next();
                total++;
                boolean ext = false, thunk = false;
                try { ext = f.isExternal(); } catch (Throwable t) {}
                try { thunk = f.isThunk(); } catch (Throwable t) {}
                if (ext || thunk) continue;

                String entry = f.getEntryPoint().toString();
                String bare = entry.startsWith("0x") || entry.startsWith("0X") ? entry.substring(2) : entry;
                boolean selected = all || entrySet.contains(entry.toLowerCase(Locale.ROOT)) ||
                        entrySet.contains(bare.toLowerCase(Locale.ROOT));
                if (!selected) {
                    String lname = f.getName().toLowerCase(Locale.ROOT);
                    for (String sub : nameSubs) {
                        if (lname.contains(sub)) { selected = true; break; }
                    }
                }
                if (!selected) continue;
                matched++;

                DecompileResults res;
                try {
                    res = ifc.decompileFunction(f, 60, monitor);
                } catch (Throwable t) {
                    failed++;
                    w.println("\n/* DECOMPILE EXCEPTION " + entry + " " + f.getName() + ": " + t + " */");
                    continue;
                }
                w.println("\n/* ===== FUNC " + entry + " " + f.getName() + " =====");
                if (res != null && res.decompileCompleted()) {
                    ok++;
                    DecompiledFunction df = res.getDecompiledFunction();
                    if (df != null) w.println(df.getC());
                } else {
                    failed++;
                    String msg = res == null ? "null result" : res.getErrorMessage();
                    w.println("/* DECOMPILE FAILED: " + msg + " */");
                }
                w.flush();
            }
        } finally {
            ifc.dispose();
        }
        println("Selected " + matched + " of " + total + " functions; ok=" + ok + ", failed=" + failed);
        println("Wrote " + outFile.getAbsolutePath());
    }
}
