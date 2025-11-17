// timer.h — header-only high-resolution timer
#ifndef TIMER_H
#define TIMER_H

#ifdef _WIN32
  #define WIN32_LEAN_AND_MEAN
  #include <windows.h>
  typedef struct {
    LARGE_INTEGER freq;
    LARGE_INTEGER begin;
  } Timer;
  static inline void timer_start(Timer *t) {
    QueryPerformanceFrequency(&t->freq);
    QueryPerformanceCounter(&t->begin);
  }
  static inline double timer_stop_ms(Timer *t) {
    LARGE_INTEGER end;
    QueryPerformanceCounter(&end);
    return 1000.0 * (double)(end.QuadPart - t->begin.QuadPart) / (double)t->freq.QuadPart;
  }
#else
  #include <time.h>
  typedef struct {
    struct timespec begin;
  } Timer;
  static inline void timer_start(Timer *t) {
    clock_gettime(CLOCK_MONOTONIC, &t->begin);
  }
  static inline double timer_stop_ms(Timer *t) {
    struct timespec end;
    clock_gettime(CLOCK_MONOTONIC, &end);
    return (end.tv_sec - t->begin.tv_sec) * 1000.0 +
           (end.tv_nsec - t->begin.tv_nsec) / 1e6;
  }
#endif

#endif // TIMER_H
