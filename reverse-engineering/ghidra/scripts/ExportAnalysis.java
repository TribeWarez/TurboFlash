// Exports a broad triage view of the current Ghidra program.
// Usage (script args): <output-directory>
//@category TurboFlash
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;

public class ExportAnalysis extends GhidraScript {

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n");
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            printerr("Usage: ExportAnalysis.java <output-directory>");
            return;
        }
        File outDir = new File(args[0]);
        outDir.mkdirs();

        // Program metadata
        try (PrintWriter w = new PrintWriter(new OutputStreamWriter(
                new FileOutputStream(new File(outDir, "program.tsv")), StandardCharsets.UTF_8))) {
            w.println("key\tvalue");
            w.println("name\t" + esc(currentProgram.getName()));
            w.println("path\t" + esc(currentProgram.getExecutablePath()));
            w.println("language\t" + esc(currentProgram.getLanguageID().toString()));
            w.println("compiler\t" + esc(currentProgram.getCompilerSpec().getCompilerSpecID().toString()));
            w.println("imageBase\t" + esc(currentProgram.getImageBase().toString()));
            w.println("minAddress\t" + esc(currentProgram.getMinAddress().toString()));
            w.println("maxAddress\t" + esc(currentProgram.getMaxAddress().toString()));
            try { w.println("md5\t" + esc(currentProgram.getExecutableMD5())); } catch (Throwable t) {}
            try { w.println("sha256\t" + esc(currentProgram.getExecutableSHA256())); } catch (Throwable t) {}
            try { w.println("format\t" + esc(currentProgram.getExecutableFormat())); } catch (Throwable t) {}
            try { w.println("created\t" + esc(currentProgram.getCreationDate().toString())); } catch (Throwable t) {}
        }

        // Memory blocks / sections
        try (PrintWriter w = new PrintWriter(new OutputStreamWriter(
                new FileOutputStream(new File(outDir, "sections.tsv")), StandardCharsets.UTF_8))) {
            w.println("name\tstart\tend\tsize\tinitialized\tread\twrite\texecute\ttype");
            MemoryBlock[] blocks = currentProgram.getMemory().getBlocks();
            for (MemoryBlock b : blocks) {
                w.println(esc(b.getName()) + "\t" + b.getStart() + "\t" + b.getEnd() + "\t" +
                        b.getSize() + "\t" + b.isInitialized() + "\t" + b.isRead() + "\t" +
                        b.isWrite() + "\t" + b.isExecute() + "\t" + esc(String.valueOf(b.getType())));
            }
        }

        FunctionManager fm = currentProgram.getFunctionManager();

        // Functions
        int fnCount = 0, externalCount = 0, thunkCount = 0;
        try (PrintWriter w = new PrintWriter(new OutputStreamWriter(
                new FileOutputStream(new File(outDir, "functions.tsv")), StandardCharsets.UTF_8))) {
            w.println("entry\tname\tnamespace\tsize\texternal\tthunk\tparamCount\tcallingConvention");
            FunctionIterator it = fm.getFunctions(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Function f = it.next();
                fnCount++;
                boolean ext = false, thunk = false;
                try { ext = f.isExternal(); } catch (Throwable t) {}
                try { thunk = f.isThunk(); } catch (Throwable t) {}
                if (ext) externalCount++;
                if (thunk) thunkCount++;
                long size = 0;
                try { size = f.getBody().getNumAddresses(); } catch (Throwable t) {}
                int pc = 0;
                try { pc = f.getParameterCount(); } catch (Throwable t) {}
                String cc = "";
                try { cc = String.valueOf(f.getCallingConventionName()); } catch (Throwable t) {}
                String ns = "";
                try { ns = f.getParentNamespace().getName(true); } catch (Throwable t) {}
                w.println(f.getEntryPoint() + "\t" + esc(f.getName()) + "\t" + esc(ns) + "\t" +
                        size + "\t" + ext + "\t" + thunk + "\t" + pc + "\t" + esc(cc));
            }
        }
        println("Functions: " + fnCount + " (external=" + externalCount + ", thunks=" + thunkCount + ")");

        // Imports / external symbols
        try (PrintWriter w = new PrintWriter(new OutputStreamWriter(
                new FileOutputStream(new File(outDir, "imports.tsv")), StandardCharsets.UTF_8))) {
            w.println("library\tname\taddress");
            SymbolTable st = currentProgram.getSymbolTable();
            try {
                SymbolIterator sit = st.getExternalSymbols();
                while (sit.hasNext()) {
                    Symbol s = sit.next();
                    String lib = "";
                    try { lib = s.getParentNamespace().getName(true); } catch (Throwable t) {}
                    w.println(esc(lib) + "\t" + esc(s.getName()) + "\t" + s.getAddress());
                }
            } catch (Throwable t) {
                w.println("# getExternalSymbols failed: " + esc(t.toString()));
            }
        }

        // Defined strings with code/data xrefs
        int strCount = 0, refCount = 0;
        Listing listing = currentProgram.getListing();
        ReferenceManager rm = currentProgram.getReferenceManager();
        try (PrintWriter w = new PrintWriter(new OutputStreamWriter(
                new FileOutputStream(new File(outDir, "strings_xrefs.tsv")), StandardCharsets.UTF_8))) {
            w.println("stringAddress\tstring\trefFrom\trefType\tfunctionEntry\tfunctionName");
            DataIterator dit = listing.getDefinedData(true);
            while (dit.hasNext() && !monitor.isCancelled()) {
                Data d = dit.next();
                Object v;
                try { v = d.getValue(); } catch (Throwable t) { continue; }
                if (!(v instanceof String) && !(v instanceof String[])) continue;
                String s;
                if (v instanceof String[]) {
                    s = String.join(" | ", (String[]) v);
                } else {
                    s = (String) v;
                }
                if (s == null || s.isEmpty()) continue;
                strCount++;
                Address a = d.getAddress();
                ReferenceIterator rit = rm.getReferencesTo(a);
                boolean any = false;
                while (rit.hasNext()) {
                    Reference r = rit.next();
                    Address from = r.getFromAddress();
                    Function cf = fm.getFunctionContaining(from);
                    String fEntry = "", fName = "";
                    if (cf != null) {
                        fEntry = cf.getEntryPoint().toString();
                        fName = cf.getName();
                    }
                    w.println(a + "\t" + esc(s) + "\t" + from + "\t" + esc(String.valueOf(r.getReferenceType())) +
                            "\t" + fEntry + "\t" + esc(fName));
                    any = true;
                    refCount++;
                }
                if (!any) {
                    w.println(a + "\t" + esc(s) + "\t\t\t\t");
                }
            }
        }
        println("Strings: " + strCount + ", xrefs: " + refCount);
        println("Wrote triage export to " + outDir.getAbsolutePath());
    }
}
