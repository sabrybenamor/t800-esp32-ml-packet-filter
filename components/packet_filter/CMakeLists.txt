idf_component_register(
    SRCS
        "packet_filter.c"
        "lwip_hook.c"
    INCLUDE_DIRS
        "include"
    REQUIRES
        t800_policy
    PRIV_REQUIRES
        lwip
)

# Register t800_lwip_hooks.h as lwIP's custom hook file so the stock lwIP
# component calls the T800 filter from ip4_input() without being forked.
idf_component_get_property(lwip_lib lwip COMPONENT_LIB)
target_compile_options(${lwip_lib} PRIVATE "-I${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_definitions(${lwip_lib} PRIVATE "-DESP_IDF_LWIP_HOOK_FILENAME=\"t800_lwip_hooks.h\"")
