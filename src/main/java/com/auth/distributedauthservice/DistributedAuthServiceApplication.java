package com.auth.distributedauthservice;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@SpringBootApplication
@EnableConfigurationProperties
public class DistributedAuthServiceApplication {
    public static void main(String[] args) {
        SpringApplication.run(DistributedAuthServiceApplication.class, args);
    }
}
