package com.epignosisx.configserver.security;

import org.junit.Test;
import org.springframework.security.core.GrantedAuthority;

import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class ConfigUserPrincipalTest {

    @Test
    public void exposesUsernameAndFixedFlags() {
        ConfigUserPrincipal p = new ConfigUserPrincipal("bob", new String[]{"/a"});
        assertEquals("bob", p.getUsername());
        assertEquals("not important", p.getPassword());
        assertTrue(p.isAccountNonExpired());
        assertTrue(p.isAccountNonLocked());
        assertTrue(p.isCredentialsNonExpired());
        assertTrue(p.isEnabled());
    }

    @Test
    public void authoritiesFollowScopeOrder() {
        ConfigUserPrincipal p = new ConfigUserPrincipal("bob", new String[]{"/a/**", "/b"});
        List<String> names = new ArrayList<>();
        for (GrantedAuthority a : p.getAuthorities()) {
            names.add(a.getAuthority());
        }
        assertEquals(2, names.size());
        assertEquals("/a/**", names.get(0));
        assertEquals("/b", names.get(1));
    }

    @Test
    public void emptyScopesGiveNoAuthorities() {
        assertTrue(new ConfigUserPrincipal("x", new String[0]).getAuthorities().isEmpty());
    }
}
