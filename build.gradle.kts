plugins {
    kotlin("jvm") version "2.0.21"
    kotlin("plugin.serialization") version "2.0.21"
    `maven-publish`
}

group = "io.chainge"
version = "0.1.0"

repositories {
    mavenCentral()
}

dependencies {
    // Ed25519 cryptography
    implementation("org.bouncycastle:bcprov-jdk18on:1.77")

    // JSON parsing for tests
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.6.2")

    // Testing
    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.1")
}

tasks.test {
    useJUnitPlatform()
}

kotlin {
    jvmToolchain(17)
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            from(components["java"])

            pom {
                name.set("Chainge Kernel")
                description.set("Cryptographic receipts for the Chainge protocol")
                url.set("https://github.com/ericyarmo/Chainge-Kernel.kotlin")

                licenses {
                    license {
                        name.set("MIT License")
                        url.set("https://opensource.org/licenses/MIT")
                    }
                }
            }
        }
    }
}
