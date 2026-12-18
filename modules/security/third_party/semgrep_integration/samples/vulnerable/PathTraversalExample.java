
import java.io.File;
import java.nio.file.Files;

public class PathTraversalExample {

    public String readFile(String filename) throws Exception {

        File file = new File("uploads", filename);

        return Files.readString(file.toPath());
    }
}
