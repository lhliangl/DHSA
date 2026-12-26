import org.jacoco.core.analysis.Analyzer;
import org.jacoco.core.analysis.CoverageBuilder;
import org.jacoco.core.analysis.IClassCoverage;
import org.jacoco.core.data.ExecutionDataStore;
import org.jacoco.core.tools.ExecFileLoader;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Enumeration;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

/**
 * Summarize a JaCoCo exec file against the given class directories / jars.
 *
 * Usage: JacocoSummary <exec-file> <include-prefix> <path>...
 *   include-prefix: comma-separated internal class name prefixes (e.g.
 *                   "forum/,org/apache/jsp/" or "com/ruoyi/"); empty includes all.
 *   path: directory tree or jar file (Spring Boot fat jars are walked into
 *         BOOT-INF/classes and BOOT-INF/lib/*.jar as well).
 *
 * Prints one JSON line with class and LINE counter totals.
 */
public class JacocoSummary {
    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: JacocoSummary <exec> <include-prefix> <path>...");
            System.exit(2);
        }
        String include = args[1];
        ExecFileLoader loader = new ExecFileLoader();
        loader.load(new File(args[0]));
        ExecutionDataStore store = loader.getExecutionDataStore();
        CoverageBuilder builder = new CoverageBuilder();
        Analyzer analyzer = new Analyzer(store, builder);
        for (int i = 2; i < args.length; i++) {
            Path path = Paths.get(args[i]);
            if (Files.isDirectory(path)) {
                analyzeDir(path, include, analyzer);
            } else {
                analyzeJar(path, include, analyzer);
            }
        }
        long covered = 0;
        long missed = 0;
        int classes = 0;
        for (IClassCoverage coverage : builder.getClasses()) {
            covered += coverage.getLineCounter().getCoveredCount();
            missed += coverage.getLineCounter().getMissedCount();
            classes++;
        }
        System.out.printf(
                "{\"classes\": %d, \"line_covered\": %d, \"line_missed\": %d}%n",
                classes, covered, missed);
    }

    private static boolean included(String className, String prefix) {
        if (prefix.isEmpty()) {
            return true;
        }
        for (String part : prefix.split(",")) {
            if (className.startsWith(part)) {
                return true;
            }
        }
        return false;
    }

    private static void analyzeDir(Path root, String include, Analyzer analyzer) throws IOException {
        try (Stream<Path> stream = Files.walk(root)) {
            for (Path file : (Iterable<Path>) stream.filter(f -> f.toString().endsWith(".class")).sorted()::iterator) {
                String relative = root.relativize(file).toString().replace(File.separatorChar, '/');
                String name = relative.substring(0, relative.length() - ".class".length());
                if (!included(name, include)) {
                    continue;
                }
                analyzer.analyzeClass(Files.readAllBytes(file), file.toString());
            }
        }
    }

    private static void analyzeJar(Path jar, String include, Analyzer analyzer) throws IOException {
        try (ZipFile zip = new ZipFile(jar.toFile())) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String entryName = entry.getName();
                if (entryName.endsWith(".class")) {
                    String name = entryName.substring(0, entryName.length() - ".class".length());
                    if (entryName.startsWith("BOOT-INF/classes/")) {
                        name = name.substring("BOOT-INF/classes/".length());
                    }
                    if (!included(name, include)) {
                        continue;
                    }
                    try (InputStream in = zip.getInputStream(entry)) {
                        analyzer.analyzeClass(in.readAllBytes(), jar + "!" + entryName);
                    }
                } else if (entryName.startsWith("BOOT-INF/lib/") && entryName.endsWith(".jar")) {
                    byte[] bytes;
                    try (InputStream in = zip.getInputStream(entry)) {
                        bytes = in.readAllBytes();
                    }
                    try (ZipInputStream nested = new ZipInputStream(new ByteArrayInputStream(bytes))) {
                        ZipEntry inner;
                        while ((inner = nested.getNextEntry()) != null) {
                            String innerName = inner.getName();
                            if (!innerName.endsWith(".class")) {
                                continue;
                            }
                            String name = innerName.substring(0, innerName.length() - ".class".length());
                            if (!included(name, include)) {
                                continue;
                            }
                            analyzer.analyzeClass(nested.readAllBytes(),
                                    jar + "!" + entryName + "!" + innerName);
                        }
                    }
                }
            }
        }
    }
}
