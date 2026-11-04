package com.humanchain.demo;

import com.humanchain.util.Hashing;

public class Main {
    public static void main(String[] args) {
        System.out.println("HumanChain a funcionar!");
        System.out.println(Hashing.sha256Hex("abc"));
    }
}