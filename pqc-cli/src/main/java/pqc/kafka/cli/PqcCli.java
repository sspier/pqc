package pqc.kafka.cli;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Spec;

@Command(
        name = "pqc",
        mixinStandardHelpOptions = true,
        version = "pqc 0.1.0",
        description = "Post-quantum (ML-KEM + AES-256-GCM) encryption for Kafka payloads.",
        subcommands = {
                KeygenCommand.class,
                EncryptCommand.class,
                DecryptCommand.class,
                InspectCommand.class,
                ServeCommand.class,
        })
public final class PqcCli implements Runnable {

    @Spec
    CommandSpec spec;

    public static void main(String[] args) {
        System.exit(commandLine().execute(args));
    }

    /** A CommandLine that prints a one-line error instead of a stack trace for failures. */
    public static CommandLine commandLine() {
        CommandLine cmd = new CommandLine(new PqcCli());
        cmd.setExecutionExceptionHandler((ex, commandLine, parseResult) -> {
            String msg = ex.getMessage() != null ? ex.getMessage() : ex.toString();
            commandLine.getErr().println("error: " + msg);
            if (System.getenv("PQC_DEBUG") != null) {
                ex.printStackTrace(commandLine.getErr());
            }
            return 1;
        });
        return cmd;
    }

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getErr());
    }
}
