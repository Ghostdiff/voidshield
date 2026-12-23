plugins {
    `java-gradle-plugin`
    kotlin("jvm") version "2.0.21"
    `maven-publish`
}

group = "com.voidshield"
version = "0.1.0"

repositories {
    mavenCentral()
    google()
}

dependencies {
    implementation(gradleApi())
    implementation("com.android.tools.build:gradle-api:8.7.3")
    implementation("org.ow2.asm:asm:9.7.1")
    implementation("org.ow2.asm:asm-commons:9.7.1")
    implementation("org.ow2.asm:asm-tree:9.7.1")

    testImplementation(kotlin("test"))
    testImplementation("org.ow2.asm:asm-util:9.7.1")
}

gradlePlugin {
    plugins {
        create("voidshield") {
            id = "com.voidshield"
            implementationClass = "com.voidshield.gradle.VoidshieldPlugin"
            displayName = "Voidshield"
            description = "One-line whole-app code protection for Android"
        }
    }
}

tasks.test {
    useJUnitPlatform()
}

kotlin {
    jvmToolchain(21)
}
