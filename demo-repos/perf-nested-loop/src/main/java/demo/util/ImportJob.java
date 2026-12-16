package demo.util;

import java.util.List;

public class ImportJob {
    private final Dedupe dedupe = new Dedupe();

    public void run(List<String> ids) {
        if (dedupe.hasDuplicates(ids)) {
            throw new IllegalArgumentException("duplicate ids");
        }
    }
}
