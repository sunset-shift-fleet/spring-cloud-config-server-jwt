package com.epignosisx.configserver.security;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class AntRequestMatcherTest {

    private final AntRequestMatcher matcher = new AntRequestMatcher();

    @Before
    public void before() {
        SecurityContextHolder.clearContext();
    }

    @After
    public void after() {
        SecurityContextHolder.clearContext();
    }

    private MockHttpServletRequest req(String uri) {
        MockHttpServletRequest r = new MockHttpServletRequest("GET", uri);
        r.setRequestURI(uri);
        return r;
    }

    private void authenticate(String... authorities) {
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("u", null, AuthorityUtils.createAuthorityList(authorities)));
    }

    @Test
    public void noAuthenticationDoesNotMatch() {
        assertFalse(matcher.matches(req("/app/default")));
    }

    @Test
    public void unauthenticatedTokenDoesNotMatch() {
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken("u", "p"));
        assertFalse(matcher.matches(req("/app/default")));
    }

    @Test
    public void matchesAntPatternAuthority() {
        authenticate("/app/**");
        assertTrue(matcher.matches(req("/app/default")));
        assertFalse(matcher.matches(req("/other/default")));
    }

    @Test
    public void anyMatchingAuthoritySuffices() {
        authenticate("/x", "/y/*");
        assertTrue(matcher.matches(req("/y/z")));
        assertTrue(matcher.matches(req("/x")));
        assertFalse(matcher.matches(req("/y/z/w")));
    }

    @Test
    public void noAuthoritiesDoesNotMatch() {
        authenticate();
        assertFalse(matcher.matches(req("/x")));
    }
}
