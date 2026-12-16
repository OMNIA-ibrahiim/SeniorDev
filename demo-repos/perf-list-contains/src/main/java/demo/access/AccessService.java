package demo.access;

import java.util.List;

public class AccessService {
    private final Filter filter = new Filter();

    public List<String> visibleUsers(List<String> users, List<String> blocked) {
        return filter.removeBlocked(users, blocked);
    }
}
