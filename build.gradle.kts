plugins {
    kotlin("jvm") version "2.4.21"
    application
}

group = "zov.cha2pic"
version = "1.0-SNAPSHOT"

application {
    mainClass.set("zov.cha2pic.MainKt")
}

repositories {
    mavenCentral()
}

dependencies {
    testImplementation(kotlin("test"))
}

kotlin {
    jvmToolchain(21)
}

tasks.test {
    useJUnitPlatform()
}