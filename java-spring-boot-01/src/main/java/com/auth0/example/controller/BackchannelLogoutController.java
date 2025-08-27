package com.auth0.example.controller;

import jakarta.servlet.http.HttpSession;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.auth0.example.service.JwtValidatorService;
import com.auth0.example.session.SessionRegistry;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

@Slf4j
@RestController
@RequestMapping("/logout")
@RequiredArgsConstructor
public class BackchannelLogoutController {
    private final JwtValidatorService jwtValidatorService;
    private final SessionRegistry sessionRegistry;

    @PostMapping("/backchannel")
    public ResponseEntity<Void> handleBackchannelLogout(@RequestParam("logout_token") String logoutToken) {
        try {
            var claims = jwtValidatorService.validateLogoutToken(logoutToken);
            String sid = claims.getStringClaim("sid");

            HttpSession session = sessionRegistry.getSession(sid);
            if (session != null) {
                 try {
                    session.invalidate();
                    log.info("SID={} のセッションを無効化しました", sid);
                } catch (IllegalStateException e) {
                    log.info("SID={} のセッションは既に無効化済みです", sid);
                }
                sessionRegistry.removeSession(sid);
            } else {
                log.warn("SID={} に対応するセッションが見つかりません", sid);
            }

            return ResponseEntity.ok().build();

        } catch (Exception e) {
            log.error("バックチャネルログアウトに失敗しました: {}", e.getMessage());
            return ResponseEntity.badRequest().build();
        }
    }
}
