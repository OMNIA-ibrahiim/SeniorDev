package demo.text;

import java.util.List;

public class CodeValidator {
    public int countValid(List<String> codes) {
        int valid = 0;
        for (String code : codes) {
            if (code.matches("[A-Z]{3}-\\d{4}")) {
                valid++;
            }
        }
        return valid;
    }
}
