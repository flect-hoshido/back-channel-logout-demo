package com.auth0.example.security;

import java.io.IOException;
import java.text.ParseException;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import com.auth0.example.session.SessionRegistry;
import com.nimbusds.jwt.SignedJWT;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

@Slf4j
@Component
@RequiredArgsConstructor
public class CustomOAuth2SuccessHandler implements AuthenticationSuccessHandler {
    private final SessionRegistry sessionRegistry;

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
            Authentication authentication) throws IOException, ServletException {
        OAuth2AuthenticationToken token = (OAuth2AuthenticationToken) authentication;

        OidcUser oidcUser = (OidcUser) token.getPrincipal();
        String idToken = oidcUser.getIdToken().getTokenValue();

        try {
            SignedJWT signedJWT = SignedJWT.parse(idToken);
            String sid = signedJWT.getJWTClaimsSet().getStringClaim("sid");

            HttpSession session = request.getSession();
            sessionRegistry.registerSession(sid, session);

            log.info("認証成功: SID={} をセッションに登録しました。", sid);
        } catch (ParseException e) {
            log.error("IDトークンの解析に失敗しました: {}", e.getMessage());
        }

        response.sendRedirect("/");

    }

}
