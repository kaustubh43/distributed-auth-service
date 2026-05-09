package com.auth.distributedauthservice;

import org.springframework.boot.SpringApplication;

public class TestDistributedAuthServiceApplication {

    public static void main(String[] args) {
        SpringApplication.from(DistributedAuthServiceApplication::main).with(TestcontainersConfiguration.class).run(args);
    }

}
