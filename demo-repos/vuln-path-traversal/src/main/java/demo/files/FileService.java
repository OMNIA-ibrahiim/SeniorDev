package demo.files;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;

public class FileService {
    private static final String BASE_DIR = "/var/app/uploads";

    public String readFile(String fileName) throws IOException {
        File file = new File(BASE_DIR, fileName);
        return new String(Files.readAllBytes(file.toPath()));
    }
}
