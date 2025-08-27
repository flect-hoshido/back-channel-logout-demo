package com.auth0.example.session;

import java.util.concurrent.ConcurrentHashMap;

import jakarta.servlet.http.HttpSession;

import org.springframework.stereotype.Component;

@Component
public class SessionRegistry {
    private final ConcurrentHashMap<String, HttpSession> sessionMap = new ConcurrentHashMap<>();

    public void registerSession(String sid, HttpSession session) {
        sessionMap.put(sid, session);
    }

    public HttpSession getSession(String sid) {
        return sessionMap.get(sid);
    }

    public void removeSession(String sid) {
        sessionMap.remove(sid);
    }
}
