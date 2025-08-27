package com.auth0.example.controller;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class RedirectController {
    @Value("${auth0.domain}")
    private String auth0Domain;

    @Value("${auth0.client-id}")
    private String clientId;

    @GetMapping("/logout/redirect")
    public String redirectToAuth0Login() {
        return "redirect:https://" + auth0Domain +
                "/authorize?response_type=code&client_id=" + clientId +
                "&redirect_uri=https://stunning-system-7v6v9g9vvrgc6v6-8080.app.github.dev/login/oauth2/code/auth0";
    }
}