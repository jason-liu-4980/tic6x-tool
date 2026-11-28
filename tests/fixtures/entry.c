#include <c6x.h>

extern int packed_dot(const short *left, const short *right, int count);
extern __float2_t packed_complex(__float2_t left, __float2_t right);
extern int far_kernel(int value);
extern void wide_logic(void);
extern void flow_wrapper(int count);
extern void flow_stack_wrapper(int count);
extern void compact_probe(void);
extern void pointer_probe(void);
extern int switch_probe(unsigned selector, int value);
extern int guarded_switch(unsigned selector);
extern int split_switch(unsigned selector);
extern int body_queue(int value);
extern int body_rts_probe(int value);
extern int body_skip_probe(int value);
extern int body_register_probe(void);
extern int software_loop_probe(int value, int count);
extern void scheduled_pointer_probe(void (**out)(void));
extern void fixture_slot_writes(int (*fn)(int));
extern int fixture_slot_path_probe(int guard);
extern int fixture_slot_join_probe(int guard);
extern int fixture_while_slot_probe(void);
extern int fixture_stack_callback_probe(int (*fn)(int), int guard);
extern void fixture_slot_delay_store_probe(void);
extern int fixture_predicated_call(int enable);
extern int fixture_startup_hook_probe(void);
extern int fixture_mvc_hook_probe(void);
extern void fixture_exit_snapshot(void);
extern void fixture_exit_sink(void);
extern int fixture_context_probe(void);
extern int fixture_default_probe(int guard);
extern int fixture_path_probe(int guard);
extern int fixture_registry_probe(void);
extern int fixture_registry_selector_probe(int skip);
extern int fixture_notify_probe(unsigned message);
extern int fixture_cursor_probe(void);
extern void fixture_guarded_store_probe(void);
extern void fixture_indexed_null_probe(unsigned int selector);
extern void fixture_list_init(unsigned int index, unsigned int selector);
extern void fixture_global_list_probe(void);
extern void fixture_empty_queue_probe(void);
extern void fixture_linker_probe(int selector);
extern void fixture_tail_context_probe(void);
extern void *fixture_driver_probe(unsigned int index, int status);
extern void fixture_scheduled_probe(void);
extern int fixture_startup_dispatch(int descriptor);
extern int fixture_zero_forward(int value, int length);
extern void fixture_clear_forward(void);
extern void fixture_counted_fill(unsigned *table);
extern void fixture_vector_init(void);
extern void fixture_install_vectors(void);
extern int fixture_vector_dispatch(unsigned vector);
extern int fixture_startup_call_probe(int descriptor);
extern int fixture_returned_callback_probe(int selector);
extern int fixture_mixed_probe(int guard);
extern void *fixture_context_launch(void *stack);
extern void fixture_context_schedule(void **save, void **next);
extern void __TI_auto_init_nobinit_nopinit(void);

static int callback(int value)
{
    return _sadd(value, 0x40000000);
}

int (*volatile selected_callback)(int) = callback;
#pragma DATA_SECTION(near_callback, ".neardata")
int (*volatile near_callback)(int) = callback;
#pragma DATA_SECTION(fixture_active_list, ".neardata")
unsigned int *volatile fixture_active_list;
unsigned int fixture_timer_lists[2][3];
#pragma DATA_SECTION(fixture_active_queue, ".neardata")
unsigned int *volatile fixture_active_queue;
#pragma DATA_SECTION(fixture_queue_running, ".neardata")
volatile unsigned int fixture_queue_running;
unsigned int fixture_queue_words[16];
#pragma DATA_ALIGN(fixture_vector_table, 8)
unsigned int fixture_vector_table[16];
unsigned int fixture_tail_object[4];
unsigned int *volatile fixture_tail_handle = fixture_tail_object;
unsigned int *volatile fixture_driver_slots[2];
unsigned int fixture_driver_objects[2][16];
#pragma DATA_SECTION(fixture_null_hook, ".neardata")
int (*volatile fixture_null_hook)(int) = 0;
#pragma DATA_SECTION(fixture_null_gate, ".neardata")
int (*volatile fixture_null_gate)(int) = 0;
#pragma DATA_SECTION(fixture_join_slot, ".data")
int (*volatile fixture_join_slot)(int) = 0;
volatile __float2_t fixture_result;
void (*fixture_pointer_out[3])(void);
void *fixture_registry_table[4];
unsigned int fixture_registry_object[2];
unsigned int fixture_registry_storage[4];
unsigned int fixture_notify_words[18];
unsigned int fixture_cursor_words[18];
unsigned int fixture_guarded_store_words[4];
unsigned int *fixture_guarded_store_table = fixture_guarded_store_words;
unsigned int fixture_indexed_null_words[8];
unsigned int *fixture_indexed_null_handle;
unsigned int **fixture_indexed_null_pointer = &fixture_indexed_null_handle;
unsigned int fixture_list_object[4];
struct fixture_list_config {
    void *reserved;
    unsigned int *object;
};
#pragma DATA_SECTION(fixture_list_configs, ".data")
struct fixture_list_config fixture_list_configs[] = {{0, fixture_list_object}};

int fixture_startup_method(int value)
{
    return value + 41;
}

struct fixture_device {
    unsigned int flags;
    int (*method)(int value);
};

#pragma DATA_SECTION(fixture_startup_device, ".data")
struct fixture_device fixture_startup_device = {0, fixture_startup_method};
struct fixture_stream {
    struct fixture_device *device;
    int value;
};
#pragma DATA_SECTION(fixture_startup_streams, ".data")
struct fixture_stream fixture_startup_streams[4] = {
    {&fixture_startup_device, 1}, {0, 0}, {&fixture_startup_device, 2}, {&fixture_startup_device, 3}
};
#pragma DATA_SECTION(fixture_context_switch_pointer, ".data")
void (*volatile fixture_context_switch_pointer)(void **save, void **next) = fixture_context_schedule;
#pragma DATA_SECTION(fixture_exit_entries, ".data")
void (*volatile fixture_exit_entries[2])(void) = {fixture_exit_snapshot, fixture_exit_sink};
#pragma DATA_ALIGN(fixture_context_stack, 8)
static unsigned int fixture_context_stack[24];
#define TILE "c66x:dotp2:sadd:dmpysp:cmpysp:daddsp:"
#define TILE4 TILE TILE TILE TILE
volatile char fixture_seed[] = TILE4 TILE4 TILE4 TILE4;

int c66_fixture_entry(const short *left, const short *right, int count,
                      __float2_t a, __float2_t b)
{
    __TI_auto_init_nobinit_nopinit();
    int dot = packed_dot(left, right, count);
    fixture_result = packed_complex(a, b);
    wide_logic();
    flow_wrapper(count);
    flow_stack_wrapper(count);
    compact_probe();
    fixture_slot_writes(callback);
    fixture_slot_delay_store_probe();
    fixture_guarded_store_probe();
    fixture_indexed_null_probe((unsigned int)count);
    fixture_list_init(0, (unsigned int)count);
    fixture_global_list_probe();
    fixture_empty_queue_probe();
    fixture_linker_probe(count);
    fixture_tail_context_probe();
    fixture_driver_probe(1, 0);
    fixture_scheduled_probe();
    pointer_probe();
    scheduled_pointer_probe(fixture_pointer_out);
    fixture_context_launch(&fixture_context_stack[22]);
    fixture_clear_forward();
    unsigned loop_table[16];
    fixture_counted_fill(loop_table);
    fixture_vector_init();
    fixture_install_vectors();
    return selected_callback(far_kernel(dot)) + fixture_seed[(unsigned)count & 63]
        + switch_probe((unsigned)count, dot) + guarded_switch((unsigned)count)
        + split_switch((unsigned)count) + body_queue(count) + body_rts_probe(count)
        + body_skip_probe(count) + body_register_probe() + software_loop_probe(dot, 9) + fixture_context_probe()
        + fixture_default_probe(count) + fixture_path_probe(count)
        + fixture_registry_probe() + fixture_registry_selector_probe(count) + fixture_notify_probe((unsigned)count)
        + fixture_cursor_probe()
        + fixture_startup_dispatch(count) + fixture_zero_forward(count, 4) + (int)loop_table[15]
        + fixture_vector_dispatch((unsigned)count & 15)
        + fixture_startup_call_probe(count) + fixture_returned_callback_probe(count)
        + fixture_mixed_probe(count) + fixture_slot_path_probe(count)
        + fixture_slot_join_probe(count) + fixture_while_slot_probe() + fixture_stack_callback_probe(callback, count)
        + fixture_predicated_call(count) + fixture_startup_hook_probe() + fixture_mvc_hook_probe();
}
