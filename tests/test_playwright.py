from playwright.sync_api import expect, sync_playwright


def test_login_page():
    with sync_playwright() as p:
        request = p.request.new_context(
            base_url="http://127.0.0.1:5000"
        )

        response = request.get("/login")

        assert response.status == 200
        assert "Sign in" in response.text()

        request.dispose()


def test_login_form_is_displayed(page):
    page.goto("http://127.0.0.1:5000/login")

    expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
    expect(page.get_by_label("Username")).to_be_visible()
    expect(page.get_by_label("Password")).to_be_visible()