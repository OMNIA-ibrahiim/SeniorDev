package demo.util;

import java.util.List;

public class Dedupe {
    public boolean hasDuplicates(List<String> items) {
        for (int i = 0; i < items.size(); i++) {
            for (int j = i + 1; j < items.size(); j++) {
                if (items.get(i).equals(items.get(j))) {
                    return true;
                }
            }
        }
        return false;
    }
}
