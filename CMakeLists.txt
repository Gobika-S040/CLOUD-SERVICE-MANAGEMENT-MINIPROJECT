cmake_minimum_required(VERSION 3.16)
project(SDG16_RiskMatrix C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_executable(sdg16_risk src/main.c src/risk.c)

target_include_directories(sdg16_risk PRIVATE include)
