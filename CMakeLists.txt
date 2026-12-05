# Dual CMakeLists.txt: registers natively as an ESP-IDF component when
# ESP_PLATFORM is set, and builds standard static libraries (cesp + cesp_ike)
# on hosted Linux/macOS/Windows toolchains.

set(CESP_SRCS
    src/esp_crypto.c
    src/esp_crypto_aes_gcm.c
    src/esp_crypto_aes_ni.c
    src/esp_packet.c
    src/esp_replay.c
    src/esp_session.c
    src/esp_spd.c
    src/esp_trace.c
)

set(CESP_IKE_SRCS
    src/ike/ikev2_crypto.c
    src/ike/ikev2_wire.c
    src/ike/ikev2_ed25519.c
    src/ike/esp_ikev2.c
)

set(CESP_XWING_SRCS
    third_party/c-xwing/src/fips202.c
    third_party/c-xwing/src/x25519.c
    third_party/c-xwing/src/mlkem768.c
    third_party/c-xwing/src/xwing.c
)

if(ESP_PLATFORM)
    idf_component_register(
        SRCS ${CESP_SRCS} ${CESP_IKE_SRCS} ${CESP_XWING_SRCS}
        INCLUDE_DIRS "include" "third_party/c-xwing/include"
    )
    target_compile_options(${COMPONENT_LIB} PRIVATE -std=c11 -O2 -Wall -Wextra -fno-common)
else()
    cmake_minimum_required(VERSION 3.16)
    project(c_esp LANGUAGES C)

    add_library(cesp STATIC ${CESP_SRCS})
    target_include_directories(cesp PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_options(cesp PRIVATE -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow -Wvla -fno-common)

    add_library(cesp_xwing STATIC ${CESP_XWING_SRCS})
    target_include_directories(cesp_xwing PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/third_party/c-xwing/include)
    target_compile_options(cesp_xwing PRIVATE -std=c11 -O3 -Wall -Wextra -Werror -Wpedantic -fno-common)

    add_library(cesp_ike STATIC ${CESP_IKE_SRCS})
    target_include_directories(cesp_ike PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_link_libraries(cesp_ike PUBLIC cesp cesp_xwing)
    target_compile_options(cesp_ike PRIVATE -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow -Wvla -fno-common)
endif()
