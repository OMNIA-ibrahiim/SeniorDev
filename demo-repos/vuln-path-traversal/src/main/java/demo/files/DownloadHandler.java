package demo.files;

import java.io.IOException;

public class DownloadHandler {
    private final FileService service = new FileService();

    public String handle(String requested) throws IOException {
        return service.readFile(requested);
    }
}
