package demo.net;

import java.io.IOException;

public class DiagnosticsController {
    private final NetworkTools tools = new NetworkTools();

    public String check(String host) throws IOException {
        return tools.ping(host);
    }
}
