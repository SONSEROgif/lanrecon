// Decompile.java — Ghidra headless post-script: dump decompiled functions.
// Used by reveng.py: analyzeHeadless ... -postScript Decompile.java
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class Decompile extends GhidraScript {
    @Override
    public void run() throws Exception {
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        FunctionIterator funcs =
            currentProgram.getFunctionManager().getFunctions(true);
        int count = 0;
        while (funcs.hasNext() && count < 60) {
            Function f = funcs.next();
            DecompileResults res = ifc.decompileFunction(f, 30, monitor);
            println("===== " + f.getName() + " @ " + f.getEntryPoint() + " =====");
            if (res != null && res.getDecompiledFunction() != null) {
                println(res.getDecompiledFunction().getC());
            }
            count++;
        }
        ifc.dispose();
        println("[Decompile.java] functions: " + count);
    }
}
