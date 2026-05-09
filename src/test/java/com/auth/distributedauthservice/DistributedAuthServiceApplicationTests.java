package com.auth.distributedauthservice;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;

@Import(TestcontainersConfiguration.class)
@SpringBootTest
class DistributedAuthServiceApplicationTests {

    @Test
    void contextLoads() {
    }

}
