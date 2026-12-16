package demo.access;

import java.util.ArrayList;
import java.util.List;

public class Filter {
    public List<String> removeBlocked(List<String> users, List<String> blocked) {
        List<String> result = new ArrayList<>();
        for (String user : users) {
            if (!blocked.contains(user)) {
                result.add(user);
            }
        }
        return result;
    }
}
