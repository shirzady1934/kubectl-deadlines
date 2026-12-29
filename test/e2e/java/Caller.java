// SPDX-License-Identifier: GPL-3.0-or-later

// Java side of the kind e2e run: an open-loop OkHttp caller with a call
// timeout. It prints its own measurements every 10 s as one JSON line.
import java.io.IOException;
import java.io.InterruptedIOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import okhttp3.Call;
import okhttp3.Callback;
import okhttp3.ConnectionPool;
import okhttp3.Dispatcher;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.Response;

public final class Caller {
  private static final Map<String, List<Double>> rec = new HashMap<>();
  private static final Map<String, Long> counts = new HashMap<>();

  private static synchronized void add(String kind, long nanos) {
    rec.computeIfAbsent(kind, k -> new ArrayList<>()).add(nanos / 1e6);
  }

  private static synchronized void count(String kind) {
    counts.merge(kind, 1L, Long::sum);
  }

  private static synchronized void print() {
    StringBuilder b = new StringBuilder("{\"role\":\"client\",\"t\":" + System.currentTimeMillis() * 1000000L);
    for (Map.Entry<String, List<Double>> e : rec.entrySet()) {
      List<Double> c = new ArrayList<>(e.getValue());
      Collections.sort(c);
      double p50 = c.get(Math.max(0, (int) Math.ceil(0.5 * c.size()) - 1));
      double p99 = c.get(Math.max(0, (int) Math.ceil(0.99 * c.size()) - 1));
      b.append(String.format(",\"%s\":{\"n\":%d,\"p50_ms\":%.3f,\"p99_ms\":%.3f}", e.getKey(), c.size(), p50, p99));
    }
    for (Map.Entry<String, Long> e : counts.entrySet()) {
      b.append(String.format(",\"%s_count\":%d", e.getKey(), e.getValue()));
    }
    System.out.println(b.append('}'));
  }

  public static void main(String[] args) {
    String target = args[0];
    double rate = Double.parseDouble(args[1]);
    long timeoutMs = Long.parseLong(args[2]);
    Dispatcher d = new Dispatcher();
    d.setMaxRequests(2000);
    d.setMaxRequestsPerHost(2000);
    OkHttpClient c = new OkHttpClient.Builder()
        .dispatcher(d)
        .connectionPool(new ConnectionPool(256, 90, TimeUnit.SECONDS))
        .protocols(List.of(Protocol.HTTP_1_1))
        .callTimeout(timeoutMs, TimeUnit.MILLISECONDS)
        .retryOnConnectionFailure(false)
        .build();
    ScheduledExecutorService s = Executors.newScheduledThreadPool(2);
    s.scheduleAtFixedRate(Caller::print, 10, 10, TimeUnit.SECONDS);
    s.scheduleAtFixedRate(() -> {
      long start = System.nanoTime();
      c.newCall(new Request.Builder().url(target).build()).enqueue(new Callback() {
        @Override public void onFailure(Call call, IOException e) {
          if (e instanceof InterruptedIOException) {
            add("timeout", System.nanoTime() - start);
          } else {
            count("error");
          }
        }

        @Override public void onResponse(Call call, Response r) {
          try (r) {
            r.body().bytes();
            add("ok", System.nanoTime() - start);
          } catch (IOException e) {
            add("timeout", System.nanoTime() - start);
          }
        }
      });
    }, 0, (long) (1e9 / rate), TimeUnit.NANOSECONDS);
  }
}
