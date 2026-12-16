package demo.web;

public class PageController {
    private final GreetingPage page = new GreetingPage();

    public String show(String nameParam) {
        return page.render(nameParam);
    }
}
