
public class CommandInjectionExample {

    public void pingHost(String host) throws Exception {

        String command = "cmd.exe /c ping " + host;

        Runtime.getRuntime().exec(command);
    }
}
