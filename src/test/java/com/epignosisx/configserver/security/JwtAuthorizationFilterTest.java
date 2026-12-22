package com.epignosisx.configserver.security;

import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTCreator;
import com.auth0.jwt.algorithms.Algorithm;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

public class JwtAuthorizationFilterTest {

    private JwtProperties props;
    private JwtAuthorizationFilter filter;

    @Before
    public void setUp() {
        SecurityContextHolder.clearContext();
        props = new JwtProperties();
        props.setSecret("s1,s2");
        filter = new JwtAuthorizationFilter((AuthenticationManager) a -> a, props);
    }

    @After
    public void tearDown() {
        SecurityContextHolder.clearContext();
    }

    private void run(String header) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/app/default");
        if (header != null) {
            req.addHeader("Authorization", header);
        }
        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(req, new MockHttpServletResponse(), chain);
        assertNotNull(chain.getRequest());
    }

    private String token(String secret, String subject, String... scope) {
        JWTCreator.Builder b = JWT.create();
        if (subject != null) {
            b.withSubject(subject);
        }
        if (scope != null) {
            b.withArrayClaim("scope", scope);
        }
        return b.sign(Algorithm.HMAC512(secret.getBytes()));
    }

    private List<String> authorities(Authentication a) {
        List<String> l = new ArrayList<>();
        a.getAuthorities().forEach(g -> l.add(g.getAuthority()));
        return l;
    }

    @Test
    public void noHeaderPassesThroughWithoutAuthentication() throws Exception {
        run(null);
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    public void nonBearerHeaderPassesThrough() throws Exception {
        run("Basic abc");
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    public void validTokenAuthenticates() throws Exception {
        run("Bearer " + token("s1", "alice", "/a/**", "/b"));
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        assertEquals("alice", a.getPrincipal());
        assertNull(a.getCredentials());
        assertEquals(2, authorities(a).size());
        assertEquals("/a/**", authorities(a).get(0));
        assertEquals("/b", authorities(a).get(1));
    }

    @Test
    public void tokenSignedWithSecondSecretIsAccepted() throws Exception {
        run("Bearer " + token("s2", "bob", "/x"));
        assertEquals("bob", SecurityContextHolder.getContext().getAuthentication().getPrincipal());
    }

    @Test
    public void tokenWithUnknownSecretIsRejected() throws Exception {
        run("Bearer " + token("other", "bob", "/x"));
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    public void garbageTokenIsRejected() throws Exception {
        run("Bearer not-a-jwt");
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    public void emptySecretConfigRejectsToken() throws Exception {
        props.setSecret("");
        run("Bearer " + token("s1", "bob", "/x"));
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    public void missingSubjectIsRejected() throws Exception {
        run("Bearer " + token("s1", null, "/x"));
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    public void missingScopeIsRejected() throws Exception {
        run("Bearer " + token("s1", "bob", (String[]) null));
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    public void emptyScopeIsRejected() throws Exception {
        run("Bearer " + token("s1", "bob"));
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    public void failedTokenClearsPreviousAuthentication() throws Exception {
        run("Bearer " + token("s1", "bob", "/x"));
        assertNotNull(SecurityContextHolder.getContext().getAuthentication());
        run("Bearer garbage");
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }
}
