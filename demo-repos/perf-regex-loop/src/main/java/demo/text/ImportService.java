package demo.text;

import java.util.List;

public class ImportService {
    private final CodeValidator validator = new CodeValidator();

    public int acceptedCodes(List<String> codes) {
        return validator.countValid(codes);
    }
}
